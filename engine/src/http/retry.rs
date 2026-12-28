use super::*;
use crate::store::Store;
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(super) struct Budget<'a> {
    pub store: &'a Store,
    pub origin: [u8; 32],
    pub spent: u8,
    pub limit: u8,
}

impl Budget<'_> {
    pub fn admit(&mut self, origin: &str) -> ve_http::Result<()> {
        self.origin = Sha256::digest(origin).into();
        let until = self
            .store
            .http_until(self.origin, None)
            .map_err(|_| TransportError::Sink)?;
        if until > now() {
            return Err(TransportError::Cooling(until));
        }
        Ok(())
    }
    pub fn retry(
        &mut self,
        e: TransportError,
        stop: &dyn Fn() -> bool,
    ) -> std::result::Result<(), Failure> {
        use TransportError::*;
        let deadline = match e {
            Temporary(t) => t.unwrap_or_default(),
            Timeout | Connection | Dns | Truncated => 0,
            _ => return Err(Failure::Transport(e)),
        };
        let delay = 1000u64 << self.spent.min(4);
        let mut seed = [0; 2];
        let jitter = if getrandom::fill(&mut seed).is_ok() {
            u16::from_le_bytes(seed) as u64 % (delay / 2 + 1)
        } else {
            0
        };
        let until = self
            .store
            .http_until(self.origin, Some(deadline.max(now() + delay - jitter)))?;
        // Return longer deadlines to the host so other origins can make progress.
        if until.saturating_sub(now()) > 2000 {
            return Err(Failure::Transport(Cooling(until)));
        }
        if self.spent >= self.limit {
            return Err(Failure::Transport(e));
        }
        #[cfg(feature = "lab-metrics")]
        metrics::retry();
        self.spent += 1;
        while until > now() {
            if stop() {
                return Err(Failure::Interrupted);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}
