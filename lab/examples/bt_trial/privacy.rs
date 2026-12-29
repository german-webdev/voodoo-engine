//! Concurrent public and private tasks in one isolated Rust owner.
use std::fs::File;
use std::io::Read;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use ve_lab::{bt::*, rasterbar::Rasterbar};

fn wait(mut ready: impl FnMut() -> Result<bool, Error>) -> Result<(), Error> {
    let end = Instant::now() + Duration::from_secs(12);
    while !ready()? {
        if Instant::now() >= end {
            return Err(Error::Unconfirmed);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

pub fn concurrent(backend: &mut Rasterbar, limits: &Limits, private: &[u8]) -> Result<(), Error> {
    let mut public = Vec::new();
    File::open("second")
        .and_then(|f| {
            f.take(limits.metadata_bytes as u64 + 1)
                .read_to_end(&mut public)
        })
        .map_err(|_| Error::Storage)?;
    let cwd = std::env::current_dir().map_err(|_| Error::Storage)?;
    let mut prepare = |raw: &[u8], restricted: bool| {
        let manifest = backend.inspect(raw, limits)?;
        if manifest.private != restricted || manifest.files.len() != 1 {
            return Err(Error::Invalid);
        }
        let stale = Resume {
            build: backend.capabilities().build,
            version: 1,
            // A stale compact peer must not authorize the trap.
            blob: b"d5:peers6:\x7f\0\0\x01\x4b\x00e".to_vec(),
        };
        let grant = Grant {
            task: if restricted { 1 } else { 2 },
            epoch: 1,
            staging_root: &cwd.join(if restricted { "payload" } else { "parallel" }),
            resume: restricted.then_some(&stale),
        };
        let policy = Policy {
            discovery: if restricted {
                Discovery::Tracker(0)
            } else {
                Discovery::Public {
                    dht: true,
                    pex: false,
                }
            },
            transport: Transport::Tcp,
            seed: Seed::Off,
            upload_bytes_per_second: None,
        };
        backend.prepare(
            &manifest,
            Selection {
                manifest: manifest.id,
                files: vec![0],
            },
            grant,
            policy,
        )
    };
    let mut restricted = prepare(private, true)?;
    let mut open = prepare(&public, false)?;
    restricted.run(1)?;
    wait(|| Ok(cwd.join("connected").exists() && restricted.sample()?.peers == 1))?;
    open.run(1)?;
    wait(|| {
        let progress = restricted.sample()?;
        if progress.peers != 1 || progress.verified_selected != 0 {
            return Err(Error::Unconfirmed);
        }
        Ok(matches!(open.sample()?.state, State::Verified))
    })?;
    File::create_new("release").map_err(|_| Error::Storage)?;
    wait(|| Ok(matches!(restricted.sample()?.state, State::Verified)))?;
    for mut session in [open, restricted] {
        session.pause()?;
        session.recheck(&AtomicBool::new(false))?;
        session.shutdown()?;
    }
    println!("parallel verified");
    Ok(())
}

/// A suggestion may arrive late. Only the exact source generation can use it.
pub fn silence(backend: &mut Rasterbar, limits: &Limits, input: &[u8]) -> Result<(), Error> {
    let uri = std::str::from_utf8(input).map_err(|_| Error::Invalid)?;
    let cancel = AtomicBool::new(false);
    let tracker = Discovery::Tracker(0);
    let public = Discovery::Public {
        dht: true,
        pex: false,
    };
    let original = backend.stage_magnet(uri)?;
    let next = backend.stage_magnet(&format!("{uri}&tr=http://127.0.0.1:19085/announce"))?;
    let current = backend.stage_magnet(uri)?;
    for (stale, grant) in [(&original, public), (&next, tracker)] {
        assert!(matches!(
            backend.approve_magnet(stale, limits, grant, &cancel),
            Err(Error::Blocked)
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        assert!(matches!(
            backend.approve_magnet(&current, limits, Discovery::default(), &cancel),
            Err(Error::Blocked)
        ));
        assert!(backend.admitted_digest().is_none());
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    assert!(matches!(
        backend.approve_magnet(&current, limits, public, &AtomicBool::new(true)),
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        backend.approve_magnet(&current, limits, public, &cancel),
        Err(Error::Blocked)
    ));
    println!("silent cancelled");
    Ok(())
}
