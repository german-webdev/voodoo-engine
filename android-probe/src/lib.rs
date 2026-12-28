//! Linkage test only. This is not a stable ABI.
use std::{path::Path, time::Duration};
use voodoo_engine::{Config, Engine, Shutdown, capabilities};

/// Exercise the existing-profile path, with no transfer or subprocess.
///
/// # Safety
/// Caller supplies a readable UTF-8 byte slice for the duration of the call.
/// It must designate a disposable, private test profile.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ve_probe(bytes: *const u8, len: usize) -> i32 {
    if bytes.is_null() || len == 0 || len > 4096 {
        return -1;
    }
    std::panic::catch_unwind(|| {
        // SAFETY: the caller guarantees readable memory, length is bounded above.
        let buf = unsafe { std::slice::from_raw_parts(bytes, len) };
        let Ok(path) = std::str::from_utf8(buf) else {
            return -1;
        };
        let Ok(mut e) = Engine::open(Path::new(path), Config::default()) else {
            return -2;
        };
        if e.snapshot().major != capabilities().major
            || e.shutdown(Duration::from_secs(2)) != Shutdown::Clean
        {
            return -3;
        }
        0
    })
    .unwrap_or(-4)
}
