//! One B-A measurement. The supervisor owns the start and return clocks.
use std::fs::File;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use ve_lab::{bt::*, rasterbar::Rasterbar};

const PREFIX: u64 = 8 << 20;
const TOTAL: u64 = 64 << 20;
const PERIOD: Duration = Duration::from_millis(50);

fn signal(key: &str) -> Result<(), Error> {
    File::create_new(key)
        .map(|_| ())
        .map_err(|_| Error::Storage)
}

fn wait(key: &str, seconds: u64) -> Result<(), Error> {
    let start = Instant::now();
    while !Path::new(key).try_exists().map_err(|_| Error::Storage)? {
        if start.elapsed() > Duration::from_secs(seconds) {
            return Err(Error::Unconfirmed);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}

#[derive(Default)]
struct Polls {
    late: Duration,
    count: u64,
    missed: u64,
}

impl Polls {
    fn next(&mut self, due: &mut Instant) {
        std::thread::sleep(due.saturating_duration_since(Instant::now()));
        let delay = due.elapsed();
        self.late = self.late.max(delay);
        self.count += 1;
        *due += PERIOD;
        while *due <= Instant::now() {
            self.missed += 1;
            *due += PERIOD;
        }
    }
}

pub enum Plan {
    Clean,
    Return,
    Long,
}

fn queued(
    backend: &mut Rasterbar,
    limits: &Limits,
    epoch: u64,
    polls: &mut Polls,
) -> Result<(), Error> {
    use std::io::Read;
    let mut raw = Vec::new();
    File::open("second")
        .and_then(|f| {
            f.take(limits.metadata_bytes as u64 + 1)
                .read_to_end(&mut raw)
        })
        .map_err(|_| Error::Storage)?;
    let dir = std::env::current_dir()
        .map_err(|_| Error::Storage)?
        .join(format!("other-{epoch}"));
    let manifest = backend.inspect(&raw, limits)?;
    if manifest.private || manifest.files.len() != 1 || manifest.files[0].bytes != 3 << 18 {
        return Err(Error::Invalid);
    }
    let mut session = backend.prepare(
        &manifest,
        Selection {
            manifest: manifest.id,
            files: vec![0],
        },
        Grant {
            task: 1 + epoch,
            epoch: 1,
            staging_root: &dir,
            resume: None,
        },
        Policy {
            discovery: Discovery::Tracker(0),
            transport: Transport::Tcp,
            seed: Seed::Off,
            upload_bytes_per_second: None,
        },
    )?;
    session.run(1)?;
    let began = Instant::now();
    let mut due = began;
    loop {
        polls.next(&mut due);
        let sample = session.sample()?;
        if sample.uploaded != 0 || began.elapsed() > Duration::from_secs(40) {
            return Err(Error::Unconfirmed);
        }
        match sample.state {
            State::Running => {}
            State::Verified if sample.verified_selected == 3 << 18 => break,
            _ => return Err(Error::Unconfirmed),
        }
    }
    session.pause()?;
    session.recheck(&AtomicBool::new(false))?;
    session.shutdown()?;
    signal(&format!("queued-{epoch}"))
}

pub fn trial(
    backend: &mut Rasterbar,
    limits: &Limits,
    raw: &[u8],
    plan: Plan,
) -> Result<(), Error> {
    let cancel = AtomicBool::new(false);
    let discovery = Discovery::Tracker(0);
    let root = std::env::current_dir()
        .map_err(|_| Error::Storage)?
        .join("payload");
    let mut polls = Polls::default();
    signal("ready")?;
    wait("add", 10)?;
    let start = Instant::now();
    let breaks = match plan {
        Plan::Clean => 0,
        Plan::Return => 1,
        Plan::Long => 6,
    };
    let long = matches!(plan, Plan::Long);
    let deadline = Duration::from_secs(if long { 265 } else { 180 });
    for epoch in 1..=breaks + 1 {
        let marker = |name: &str| {
            if long {
                format!("{name}-{epoch}")
            } else {
                name.to_owned()
            }
        };
        let began = Instant::now();
        let manifest = if raw.starts_with(b"magnet:") {
            let uri = std::str::from_utf8(raw).map_err(|_| Error::Invalid)?;
            let source = backend.stage_magnet(uri)?;
            backend.approve_magnet(&source, limits, discovery, &cancel)?
        } else {
            backend.inspect(raw, limits)?
        };
        let ready = Instant::now();
        if manifest.private || manifest.files.len() != 1 || manifest.files[0].bytes != TOTAL {
            return Err(Error::Invalid);
        }
        let selection = Selection {
            manifest: manifest.id,
            files: vec![manifest.files[0].id],
        };
        let selected = Instant::now();
        let mut slot = backend.prepare(
            &manifest,
            selection,
            Grant {
                task: 1,
                epoch,
                staging_root: &root,
                resume: None,
            },
            Policy {
                discovery,
                transport: Transport::Tcp,
                seed: Seed::Off,
                upload_bytes_per_second: std::num::NonZeroU64::new(1 << 20),
            },
        )?;
        let granted = Instant::now();
        slot.run(epoch)?;
        let discovered = Instant::now();
        let mut due = discovered;
        let mut first = None;
        let mut prefix = None;
        let mut stall = None;
        let interrupt = epoch <= breaks;
        let baseline = (epoch - 1) * PREFIX;
        loop {
            polls.next(&mut due);
            let sample = slot.sample()?;
            if sample.uploaded != 0 || began.elapsed() > deadline {
                return Err(Error::Unconfirmed);
            }
            if first.is_none() && sample.verified_selected > baseline {
                first = Some(Instant::now());
                signal(&marker(if epoch == 1 { "first" } else { "again" }))?;
            }
            if interrupt && sample.verified_selected == baseline + PREFIX && prefix.is_none() {
                prefix = Some(Instant::now());
                signal(&marker("prefix"))?;
            }
            if prefix.is_some() && sample.verified_selected != baseline + PREFIX {
                return Err(Error::Unconfirmed);
            }
            match sample.state {
                State::Running if stall.is_none() => {}
                State::Verified if !interrupt && sample.verified_selected == TOTAL => break,
                State::Stalled(Stall::AfterProgress) if prefix.is_some() => {
                    stall.get_or_insert_with(Instant::now);
                }
                State::WaitingPeers if stall.is_some() => break,
                _ => return Err(Error::Unconfirmed),
            }
        }
        let ended = Instant::now();
        slot.pause()?;
        if !interrupt {
            slot.recheck(&cancel)?;
        }
        slot.shutdown()?;
        let elapsed = |at: Instant| (at - began).as_micros();
        println!(
            "phase {} {} {} {} {} {} {} {} {} {}",
            (began - start).as_micros(),
            elapsed(ready),
            elapsed(selected),
            elapsed(granted),
            elapsed(discovered),
            elapsed(first.ok_or(Error::Unconfirmed)?),
            prefix.map_or(0, elapsed),
            stall.map_or(0, elapsed),
            elapsed(ended),
            began.elapsed().as_micros()
        );
        if interrupt {
            signal(&marker("released"))?;
            if long {
                queued(backend, limits, epoch, &mut polls)?;
            }
            wait(&marker("available"), 80)?;
        }
    }
    if long {
        // Keep the owner available for post-drain observation through the full window.
        std::thread::sleep(Duration::from_secs(1800).saturating_sub(start.elapsed()));
    }
    println!(
        "poll {} {} {}",
        polls.count,
        polls.missed,
        polls.late.as_micros()
    );
    signal("finished")?;
    wait("observed", 10)
}
