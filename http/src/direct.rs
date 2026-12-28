use super::*;
use std::{
    cell::Cell,
    io,
    net::TcpStream,
    rc::Rc,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

pub(super) struct Direct;

#[derive(Clone)]
pub(super) struct Deadline {
    end: Rc<Cell<Option<Instant>>>,
    cancel: fn() -> bool,
    group: Option<Arc<AtomicBool>>,
}
#[derive(Debug)]
pub(super) struct Canceled;
impl std::fmt::Display for Canceled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("transfer canceled")
    }
}
impl std::error::Error for Canceled {}

impl Deadline {
    pub fn new(cancel: fn() -> bool, group: Option<Arc<AtomicBool>>) -> Self {
        Self {
            end: Rc::new(Cell::new(Some(Instant::now() + Duration::from_secs(20)))),
            cancel,
            group,
        }
    }

    pub fn headers_complete(&self) {
        self.end.set(None);
    }

    fn remaining(&self) -> io::Result<Duration> {
        if (self.cancel)()
            || self
                .group
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Err(io::Error::other(Canceled));
        }
        let idle = Duration::from_secs(5);
        match self.end.get() {
            None => Ok(idle),
            Some(end) => end
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .map(|d| d.min(idle))
                .ok_or_else(|| io::ErrorKind::TimedOut.into()),
        }
    }
}

struct Socket(TcpStream, Deadline);
impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let started = Instant::now();
        let idle = self.1.remaining()?;
        loop {
            let left = idle
                .saturating_sub(started.elapsed())
                .min(self.1.remaining()?);
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let quantum = if self.1.group.is_some() {
                left.min(Duration::from_millis(200))
            } else {
                left
            };
            self.0.set_read_timeout(Some(quantum))?;
            match self.0.read(buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
    }
}
impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(Some(self.1.remaining()?))?;
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

// A timed-out platform lookup cannot be interrupted. Keep its slot until it exits,
// never hand it a connector and bound all outstanding workers across clients.
static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        LOOKUPS.fetch_sub(1, Ordering::Relaxed);
    }
}
impl Network for Direct {
    fn lookup(&mut self, host: &str, port: u16) -> Result<Vec<IpAddr>> {
        LOOKUPS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < 16).then_some(n + 1)
            })
            .map_err(|_| Error::Dns)?;
        let slot = Slot;
        let (tx, rx) = mpsc::sync_channel(1);
        let host = host.to_owned();
        std::thread::Builder::new()
            .spawn(move || {
                let _slot = slot;
                let _ = tx.send(policy::resolve(&host, port));
            })
            .map_err(|_| Error::Dns)?;
        rx.recv_timeout(Duration::from_secs(5))
            .map_err(|_| Error::Timeout)?
    }
    fn connect(&mut self, address: SocketAddr, deadline: Deadline) -> Result<Stream> {
        let socket = TcpStream::connect_timeout(&address, Duration::from_secs(5))
            .map_err(|e| transport_error(e, Error::Connection))?;
        if socket.peer_addr().map_err(|_| Error::Connection)? != address {
            return Err(Error::DeniedAddress);
        }
        Ok(Box::new(Socket(socket, deadline)))
    }
}

#[test]
fn absolute_header_budget_does_not_reset_on_activity() {
    let deadline = Deadline::new(|| false, None);
    deadline
        .end
        .set(Some(Instant::now() - Duration::from_secs(1)));
    assert_eq!(
        deadline.remaining().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    deadline.headers_complete();
    assert_eq!(deadline.remaining().unwrap(), Duration::from_secs(5));
}
