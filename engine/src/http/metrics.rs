//! Only enabled by the instrumented lab consumer. Count each payload from
//! submission through acknowledgement, including time blocked on the channel.
use std::sync::Mutex;

static COUNTS: Mutex<Counts> = Mutex::new(Counts {
    retries: 0,
    active: 0,
    bytes: 0,
    submissions: 0,
    max_credits: 0,
    max_bytes: 0,
    max_block: 0,
});

#[derive(Clone, Copy, serde::Serialize)]
pub struct Counts {
    retries: u64,
    pub active: usize,
    pub bytes: usize,
    submissions: u64,
    max_credits: usize,
    max_bytes: usize,
    max_block: usize,
}

pub(super) fn retry() {
    COUNTS.lock().unwrap().retries += 1;
}

pub fn snapshot() -> Counts {
    *COUNTS.lock().unwrap()
}

pub(super) struct Pending(usize);
impl Pending {
    pub(super) fn acquire(bytes: usize) -> Self {
        let mut c = COUNTS.lock().unwrap();
        c.active += 1;
        c.bytes += bytes;
        c.submissions += 1;
        c.max_credits = c.max_credits.max(c.active);
        c.max_bytes = c.max_bytes.max(c.bytes);
        c.max_block = c.max_block.max(bytes);
        Self(bytes)
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        let mut c = COUNTS.lock().unwrap();
        c.active -= 1;
        c.bytes -= self.0;
    }
}
