//! Two separate owners. Inject optional untrusted hints only on the second open.
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use ve_lab::{bt::*, rasterbar::Rasterbar};

const PREFIX: u64 = 8 << 20;
const TOTAL: u64 = 64 << 20;

fn deadline(start: Instant) -> Result<(), Error> {
    if start.elapsed() > Duration::from_secs(45) {
        return Err(Error::Unconfirmed);
    }
    std::thread::sleep(Duration::from_millis(20));
    Ok(())
}

fn drain(
    mut slot: Box<dyn Session>,
    start: Instant,
    invalid: bool,
    verified: u64,
) -> Result<(), Error> {
    // Keep serving while the owner requests shutdown with a live peer.
    File::create_new("draining").map_err(|_| Error::Storage)?;
    let result = slot.shutdown();
    if invalid {
        assert_eq!(result, Err(Error::Unconfirmed));
        assert_eq!(slot.shutdown(), Err(Error::Unconfirmed));
    } else {
        result?;
        slot.shutdown()?;
        assert!(matches!(slot.sample(), Err(Error::Blocked)));
    }
    drop(slot);
    File::create_new("retired").map_err(|_| Error::Storage)?;
    // The supervisor tests the OS lease while this process is still alive.
    while !Path::new("witnessed")
        .try_exists()
        .map_err(|_| Error::Storage)?
    {
        deadline(start)?;
    }
    println!("drain {verified}");
    Ok(())
}

pub fn trial(
    backend: &mut Rasterbar,
    limits: &Limits,
    raw: &[u8],
    mode: &str,
) -> Result<(), Error> {
    let manifest = backend.inspect(raw, limits)?;
    if manifest.private || manifest.files.len() != 1 || manifest.files[0].bytes != TOTAL {
        return Err(Error::Invalid);
    }
    let cut = matches!(mode, "--cut" | "--cut-collision");
    let draining = matches!(mode, "--drain" | "--drain-invalid");
    let hint = match mode {
        "--restore-build" | "--restore-path" => Some(Resume {
            build: if mode == "--restore-build" {
                "other-build".into()
            } else {
                backend.capabilities().build
            },
            version: 1,
            blob: if mode == "--restore-build" {
                b"d11:file-format22:libtorrent resume file12:file-versioni1ee".to_vec()
            } else {
                b"d9:save_path7:../trape".to_vec()
            },
        }),
        "--restore-missing" | "--cut" | "--cut-collision" | "--drain" | "--drain-invalid" => None,
        _ => return Err(Error::Invalid),
    };
    let root = std::env::current_dir()
        .map_err(|_| Error::Storage)?
        .join("payload");
    let epoch = if cut || draining { 1 } else { 2 };
    let mut slot = backend.prepare(
        &manifest,
        Selection {
            manifest: manifest.id,
            files: vec![0],
        },
        Grant {
            task: 1,
            epoch,
            staging_root: &root,
            resume: hint.as_ref(),
        },
        Policy {
            discovery: Discovery::Tracker(0),
            transport: Transport::Tcp,
            seed: Seed::Off,
            upload_bytes_per_second: None,
        },
    )?;
    let before = slot.sample()?;
    if !matches!(before.state, State::Paused) || before.peers != 0 || before.uploaded != 0 {
        return Err(Error::Unconfirmed);
    }
    assert_eq!(slot.run(epoch - 1), Err(Error::Blocked));
    slot.run(epoch)?;
    let start = Instant::now();
    loop {
        let sample = slot.sample()?;
        if sample.uploaded != 0 || (cut && sample.verified_selected > PREFIX) {
            return Err(Error::Unconfirmed);
        }
        if draining && sample.verified_selected >= PREFIX {
            if sample.peers != 1
                || !matches!(sample.state, State::Running)
                || sample.verified_selected >= TOTAL
            {
                return Err(Error::Unconfirmed);
            }
            return drain(
                slot,
                start,
                mode == "--drain-invalid",
                sample.verified_selected,
            );
        }
        if cut && sample.verified_selected == PREFIX {
            if sample.peers != 1 {
                return Err(Error::Unconfirmed);
            }
            File::create_new("prefix").map_err(|_| Error::Storage)?;
            while !Path::new("confirmed")
                .try_exists()
                .map_err(|_| Error::Storage)?
            {
                deadline(start)?;
            }
            break;
        }
        if matches!(sample.state, State::Verified) {
            if cut || sample.verified_selected != TOTAL {
                return Err(Error::Unconfirmed);
            }
            break;
        }
        deadline(start)?;
    }
    slot.pause()?;
    if slot.checkpoint()?.is_some() {
        return Err(Error::Unconfirmed);
    }
    if cut {
        // This backend requires a full check. Persist only the owner's
        // advisory disposition. A collision must not replace an older record.
        match File::create_new("disposition") {
            Ok(mut file) if mode == "--cut" => {
                file.write_all(b"needs-recheck")
                    .and_then(|_| file.sync_all())
                    .map_err(|_| Error::Storage)?;
            }
            Err(e)
                if mode == "--cut-collision" && e.kind() == std::io::ErrorKind::AlreadyExists => {}
            _ => return Err(Error::Unconfirmed),
        }
        slot.shutdown()?;
        println!("cut {PREFIX}");
        return Ok(());
    }

    // Interrupt while a real file and partial hash state are live.
    let stop = AtomicBool::new(false);
    let mut interrupted = 0;
    let result = slot.recheck_with_progress(&stop, &mut |read| {
        interrupted = read;
        stop.store(true, Ordering::Release);
    });
    if result != Err(Error::Cancelled) || interrupted != 1 << 20 {
        return Err(Error::Unconfirmed);
    }
    slot.pause()?;
    let paused = slot.sample()?;
    if !matches!(paused.state, State::Paused) || paused.peers != 0 || paused.uploaded != 0 {
        return Err(Error::Unconfirmed);
    }
    stop.store(false, Ordering::Release);
    let mut reports = 0;
    slot.recheck_with_progress(&stop, &mut |read| {
        reports += 1;
        assert_eq!(read, reports << 20);
    })?;
    if reports != 64 {
        return Err(Error::Unconfirmed);
    }
    slot.shutdown()?;
    println!("restored {TOTAL} {interrupted} {reports}");
    Ok(())
}
