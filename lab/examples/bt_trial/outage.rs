//! A single acquisition slot. Reuse staging only after the previous worker has exited.
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use ve_lab::{bt::*, rasterbar::Rasterbar};

const PREFIX: u64 = 8 << 20;
const BLOCK: u64 = 16_384;

pub enum Case {
    Loss,
    Timer,
    Share,
    Pause,
    Disk(PathBuf),
}

fn acquire(
    backend: &mut Rasterbar,
    limits: &Limits,
    raw: &[u8],
    task: u64,
    epoch: u64,
    case: &Case,
) -> Result<Box<dyn Session>, Error> {
    let manifest = backend.inspect(raw, limits)?;
    if manifest.private || manifest.files.len() != 1 {
        return Err(Error::Invalid);
    }
    let cwd = std::env::current_dir().map_err(|_| Error::Storage)?;
    let dir = match (task, case) {
        (1, Case::Disk(dir)) => dir.clone(),
        (1, _) => cwd.join("payload"),
        _ => cwd.join("other"),
    };
    backend.prepare(
        &manifest,
        Selection {
            manifest: manifest.id,
            files: vec![0],
        },
        Grant {
            task,
            epoch,
            staging_root: &dir,
            resume: None,
        },
        Policy {
            discovery: Discovery::Tracker(0),
            transport: Transport::Tcp,
            seed: Seed::Off,
            upload_bytes_per_second: if task == 1 && matches!(case, Case::Share | Case::Disk(_)) {
                std::num::NonZeroU64::new(1 << 20)
            } else {
                None
            },
        },
    )
}

fn tick(start: Instant, seconds: u64) -> Result<(), Error> {
    if start.elapsed() > Duration::from_secs(seconds) {
        return Err(Error::Unconfirmed);
    }
    std::thread::sleep(Duration::from_millis(20));
    Ok(())
}

fn finish(mut session: Box<dyn Session>, previous: u64, sharing: bool) -> Result<Instant, Error> {
    let start = Instant::now();
    let mut first = None;
    loop {
        let sample = session.sample()?;
        if sharing && !(BLOCK..=2 * BLOCK).contains(&sample.uploaded) {
            return Err(Error::Unconfirmed);
        }
        if sample.verified_selected > previous {
            first.get_or_insert_with(Instant::now);
        }
        if matches!(sample.state, State::Verified) {
            break;
        }
        tick(start, 45)?;
    }
    if sharing {
        File::create_new("verified").map_err(|_| Error::Storage)?;
        std::thread::sleep(Duration::from_secs(1));
        let sample = session.sample()?;
        if sample.uploaded != 2 * BLOCK || !matches!(sample.state, State::Verified) {
            return Err(Error::Unconfirmed);
        }
    }
    session.pause()?;
    session.recheck(&AtomicBool::new(false))?;
    session.shutdown()?;
    first.ok_or(Error::Unconfirmed)
}

pub fn idle(backend: &mut Rasterbar, limits: &Limits, input: &[u8]) -> Result<(), Error> {
    let mut slot = acquire(backend, limits, input, 1, 1, &Case::Loss)?;
    let start = Instant::now();
    slot.run(1)?;
    let reason = loop {
        let sample = slot.sample()?;
        if sample.verified_selected != 0 {
            return Err(Error::Unconfirmed);
        }
        match sample.state {
            State::Running => {}
            State::Stalled(Stall::ConnectFailed) => break "unanswered",
            State::Stalled(Stall::ConnectedIdle) => break "choked",
            State::Stalled(Stall::NoUsefulPieces) => break "empty",
            _ => return Err(Error::Unconfirmed),
        }
        tick(start, 35)?;
    };
    let elapsed = start.elapsed().as_millis();
    File::create_new("stalled").map_err(|_| Error::Storage)?;
    if reason == "unanswered" {
        slot.pause()?;
        File::create_new("paused").map_err(|_| Error::Storage)?;
        while !Path::new("available")
            .try_exists()
            .map_err(|_| Error::Storage)?
        {
            tick(start, 40)?;
        }
        slot.run(1)?;
    }
    finish(slot, 0, false)?;
    println!("idle {reason} {elapsed}");
    Ok(())
}

pub fn trial(
    backend: &mut Rasterbar,
    limits: &Limits,
    input: &[u8],
    case: Case,
) -> Result<(), Error> {
    let mut second = Vec::new();
    File::open("second")
        .and_then(|f| {
            f.take(limits.metadata_bytes as u64 + 1)
                .read_to_end(&mut second)
        })
        .map_err(|_| Error::Storage)?;
    let mut slot = acquire(backend, limits, input, 1, 1, &case)?;
    slot.run(1)?;
    let start = Instant::now();
    let sharing = matches!(case, Case::Share | Case::Disk(_));
    let expected_upload = if sharing { BLOCK } else { 0 };
    let mut prefix = None;
    let mut stalled = None;
    loop {
        let sample = slot.sample()?;
        if sample.verified_selected == PREFIX && prefix.is_none() {
            if sample.peers != 1 || sample.uploaded != expected_upload {
                return Err(Error::Unconfirmed);
            }
            prefix = Some(Instant::now());
            File::create_new("prefix").map_err(|_| Error::Storage)?;
        }
        if prefix.is_some()
            && (sample.verified_selected != PREFIX || sample.uploaded != expected_upload)
        {
            return Err(Error::Unconfirmed);
        }
        match sample.state {
            State::Running if stalled.is_none() => {}
            State::Stalled(Stall::AfterProgress) if prefix.is_some() => {
                if stalled.is_none() {
                    stalled = Some(Instant::now());
                    File::create_new("stalled").map_err(|_| Error::Storage)?;
                }
                if matches!(case, Case::Pause)
                    && Path::new("pause")
                        .try_exists()
                        .map_err(|_| Error::Storage)?
                {
                    break;
                }
            }
            State::WaitingPeers
                if stalled.is_some() && matches!(case, Case::Loss | Case::Timer | Case::Share) =>
            {
                break;
            }
            State::LocalLimited if stalled.is_some() && matches!(case, Case::Disk(_)) => {
                // Poll the same paused handle again before the owner explicitly drains it.
                tick(start, 85)?;
                let again = slot.sample()?;
                if !matches!(again.state, State::LocalLimited)
                    || again.peers != 0
                    || again.uploaded != BLOCK
                    || again.verified_selected != PREFIX
                {
                    return Err(Error::Unconfirmed);
                }
                break;
            }
            _ => return Err(Error::Unconfirmed),
        }
        tick(start, 85)?;
    }
    let prefix = prefix.ok_or(Error::Unconfirmed)?;
    let waiting = Instant::now();
    slot.pause()?;
    let paused = slot.sample()?;
    if !matches!(paused.state, State::Paused)
        || paused.peers != 0
        || (!sharing && paused.verified_selected != PREFIX)
        || paused.uploaded != expected_upload
    {
        return Err(Error::Unconfirmed);
    }
    File::create_new("paused").map_err(|_| Error::Storage)?;
    if slot.checkpoint()?.is_some() {
        return Err(Error::Unconfirmed);
    }
    slot.shutdown()?;
    assert_eq!(slot.run(1), Err(Error::Blocked));
    File::create_new("released").map_err(|_| Error::Storage)?;
    let handed = Instant::now();
    slot = acquire(backend, limits, &second, 2, 1, &case)?;
    slot.run(1)?;
    finish(slot, 0, false)?;
    File::create_new("finished").map_err(|_| Error::Storage)?;

    if matches!(case, Case::Timer) {
        // No incoming signal. Retry through the queue one minute after
        // releasing the previous grant, consulting only the approved tracker.
        while handed.elapsed() < Duration::from_secs(60) {
            tick(prefix, 125)?;
        }
    } else {
        while !Path::new("available")
            .try_exists()
            .map_err(|_| Error::Storage)?
        {
            tick(prefix, 125)?;
        }
        // A referral cannot clear a user pause or restore disk credit.
        if !matches!(case, Case::Loss | Case::Share) {
            while !Path::new("resume")
                .try_exists()
                .map_err(|_| Error::Storage)?
            {
                tick(prefix, 132)?;
            }
        }
    }
    let ready = Instant::now();
    slot = acquire(backend, limits, input, 1, 2, &case)?;
    assert_eq!(slot.run(1), Err(Error::Blocked));
    let granted = Instant::now();
    slot.run(2)?;
    let discovered = Instant::now();
    let first = finish(slot, PREFIX, sharing)?;
    println!(
        "outage {} {} {} {} {} {} {}",
        (stalled.ok_or(Error::Unconfirmed)? - prefix).as_millis(),
        (waiting - prefix).as_millis(),
        (handed - waiting).as_millis(),
        (granted - ready).as_millis(),
        (discovered - granted).as_millis(),
        (first - discovered).as_millis(),
        prefix.elapsed().as_millis()
    );
    Ok(())
}
