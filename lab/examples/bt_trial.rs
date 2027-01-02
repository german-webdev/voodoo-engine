//! One trial owned by Rust. Only launch via the isolated supervisor.
#[path = "bt_trial/outage.rs"]
mod outage;
#[path = "bt_trial/perf.rs"]
mod perf;
#[path = "bt_trial/privacy.rs"]
mod privacy;
#[path = "bt_trial/recovery.rs"]
mod recovery;

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use ve_lab::{bt::*, rasterbar::Rasterbar};

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::new();
    for b in bytes {
        write!(result, "{b:02x}").unwrap();
    }
    result
}

fn trial() -> Result<(), Error> {
    let mut args = std::env::args_os().skip(1).map(PathBuf::from);
    let mut backend = Rasterbar::new(
        args.next().unwrap(),
        args.next().unwrap(),
        args.next().unwrap(),
    );
    let mut mode = args.next();
    let mut transport = Transport::Tcp;
    let mut rate = None;
    let seed_mode = mode.clone();
    let mut seeding = Seed::Off;
    let pause_wait = mode.as_deref().and_then(|p| p.to_str()) == Some("--wait-pause");
    let mut pause_upload = mode.as_deref().and_then(|p| p.to_str()) == Some("--upload-pause");
    let which = seed_mode
        .as_deref()
        .and_then(|p| p.to_str())
        .unwrap_or_default();
    let command = matches!(which, "--publish" | "--resume-seed");
    let discovery = match mode.as_deref().and_then(|p| p.to_str()) {
        Some("--publish" | "--resume-seed") => {
            let args = args
                .by_ref()
                .map(|arg| {
                    arg.into_os_string()
                        .into_string()
                        .map_err(|_| Error::Invalid)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let options = seed_options::Options::parse(&args)?;
            rate = Some(options.rate);
            seeding = options.seed;
            Discovery::Tracker(0)
        }
        Some(
            which @ ("--seed-ratio"
            | "--seed-default"
            | "--seed-off"
            | "--seed-collision"
            | "--seed-time"
            | "--seed-first"
            | "--seed-last"
            | "--seed-manual"
            | "--seed-change"
            | "--seed-edit"
            | "--seed-restart"
            | "--seed-owner-ratio"
            | "--seed-owner-time"
            | "--seed-restore-ratio"
            | "--seed-restore-time"
            | "--seed-spent"
            | "--seed-pause-stop"
            | "--seed-pause-change"
            | "--seed-resume-time"
            | "--seed-satisfied"),
        ) => {
            use std::num::{NonZeroU32, NonZeroU64};
            rate = NonZeroU64::new(65536);
            seeding = match which {
                "--seed-default" => Seed::default(),
                "--seed-off" => Seed::Off,
                "--seed-time"
                | "--seed-resume-time"
                | "--seed-owner-time"
                | "--seed-restore-time" => Seed::Timed(NonZeroU64::new(2).unwrap()),
                "--seed-ratio"
                | "--seed-restart"
                | "--seed-owner-ratio"
                | "--seed-restore-ratio"
                | "--seed-spent" => Seed::Ratio(NonZeroU32::new(500).unwrap()),
                "--seed-first" | "--seed-last" | "--seed-satisfied" => Seed::FirstOf {
                    seconds: NonZeroU64::new(if which == "--seed-first" { 2 } else { 30 }).unwrap(),
                    ratio_milli: NonZeroU32::new(if which == "--seed-satisfied" {
                        250
                    } else {
                        500
                    })
                    .unwrap(),
                },
                _ => Seed::UntilStopped,
            };
            Discovery::Tracker(0)
        }
        Some("--pex") => Discovery::TrackerWithPex(0),
        Some("--private-pair") => Discovery::PrivatePair(0, 1),
        Some("--upload" | "--upload-pause") => {
            rate = std::num::NonZeroU64::new(65536);
            Discovery::Tracker(0)
        }
        Some("--tracker" | "--wait-pause") => Discovery::Tracker(0),
        Some("--tiers") => Discovery::TrackerTiers,
        Some("--fallback") => Discovery::DhtWithTracker(0),
        Some("--dht") => Discovery::Public {
            dht: true,
            pex: false,
        },
        Some("--utp") => {
            transport = Transport::Utp;
            Discovery::Tracker(0)
        }
        Some("--mixed") => {
            transport = Transport::Mixed;
            Discovery::Tracker(0)
        }
        _ => Discovery::LabSeed,
    };
    if discovery != Discovery::LabSeed {
        mode = None;
    }
    let limits = Limits {
        metadata_bytes: 16 << 20,
        files: 100_000,
        pieces: 1 << 20,
        path_bytes: 1024,
        payload_bytes: 1 << 40,
    };
    let mut raw = Vec::new();
    File::open("input")
        .and_then(|f| {
            f.take(limits.metadata_bytes as u64 + 1)
                .read_to_end(&mut raw)
        })
        .map_err(|_| Error::Storage)?;
    match mode.as_deref().and_then(|p| p.to_str()) {
        Some(
            which @ ("--drain" | "--drain-invalid" | "--cut" | "--cut-collision"
            | "--restore-build" | "--restore-path" | "--restore-missing"),
        ) => return recovery::trial(&mut backend, &limits, &raw, which),
        Some(which @ ("--perf" | "--perf-return" | "--perf-long")) => {
            let plan = match which {
                "--perf-long" => perf::Plan::Long,
                "--perf-return" => perf::Plan::Return,
                _ => perf::Plan::Clean,
            };
            return perf::trial(&mut backend, &limits, &raw, plan);
        }
        Some("--idle") => return outage::idle(&mut backend, &limits, &raw),
        Some(
            "--outage" | "--outage-share" | "--outage-pause" | "--outage-disk" | "--outage-timer",
        ) => {
            let case = match mode.as_deref().and_then(|p| p.to_str()) {
                Some("--outage-share") => outage::Case::Share,
                Some("--outage-timer") => outage::Case::Timer,
                Some("--outage-pause") => outage::Case::Pause,
                Some("--outage-disk") => outage::Case::Disk(args.next().ok_or(Error::Invalid)?),
                _ => outage::Case::Loss,
            };
            return outage::trial(&mut backend, &limits, &raw, case);
        }
        Some("--silence") => return privacy::silence(&mut backend, &limits, &raw),
        Some("--parallel") => return privacy::concurrent(&mut backend, &limits, &raw),
        _ => {}
    }
    let cancel = AtomicBool::new(false);
    let inspected = if raw.starts_with(b"magnet:") && discovery != Discovery::LabSeed {
        let uri = std::str::from_utf8(&raw).map_err(|_| Error::Invalid)?;
        let prior = backend.stage_magnet(uri)?;
        let current = backend.stage_magnet(uri)?;
        assert!(matches!(
            backend.approve_magnet(&prior, &limits, discovery, &cancel),
            Err(Error::Blocked)
        ));
        let result = backend.approve_magnet(&current, &limits, discovery, &cancel);
        assert!(matches!(
            backend.approve_magnet(&current, &limits, discovery, &cancel),
            Err(Error::Blocked)
        ));
        result
    } else if raw.starts_with(b"magnet:") {
        backend.resolve(
            std::str::from_utf8(&raw).map_err(|_| Error::Invalid)?,
            &limits,
            discovery,
            &cancel,
        )
    } else {
        backend.inspect(&raw, &limits)
    };
    let manifest = match inspected {
        Ok(manifest) => manifest,
        Err(Error::PrivateConflict) if discovery != Discovery::LabSeed => {
            println!("private-conflict");
            return Ok(());
        }
        Err(Error::Invalid | Error::PrivateConflict) => {
            println!("rejected");
            return Ok(());
        }
        Err(Error::Cancelled) => {
            println!("cancelled");
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let digest = backend.admitted_digest().ok_or(Error::Unconfirmed)?;
    println!("admitted {}", hex(&digest));
    if let Some(mode) = mode {
        assert!(raw.starts_with(b"magnet:"));
        assert!(manifest.files.len() > 2);
        println!("manifest {}", hex(&manifest.id));
        if mode.as_os_str() == "--defer" {
            std::thread::sleep(Duration::from_secs(15));
            println!("deferred");
            return Ok(());
        }
        assert_eq!(mode.as_os_str(), "--resume");
    }
    let root = std::env::current_dir()
        .map_err(|_| Error::Storage)?
        .join("payload");
    let all: Vec<_> = manifest.files.iter().map(|f| f.id).collect();
    let subset = all.len() > 1;
    let choose = |files| Selection {
        manifest: manifest.id,
        files,
    };
    let grant = Grant {
        task: 1,
        epoch: 1,
        staging_root: &root,
        resume: None,
    };
    let seeded = !matches!(seeding, Seed::Off);
    let publish = seeded || command || matches!(which, "--seed-default" | "--seed-off");
    let policy = Policy {
        discovery,
        transport,
        seed: seeding,
        upload_bytes_per_second: rate,
    };
    let published = std::env::current_dir()
        .map_err(|_| Error::Storage)?
        .join("published");
    if matches!(
        which,
        "--seed-restore-ratio" | "--seed-restore-time" | "--seed-spent" | "--resume-seed"
    ) {
        let open = || {
            File::options()
                .read(true)
                .write(true)
                .open("seed-state")
                .map_err(|_| Error::Storage)
        };
        let next = |epoch| Grant {
            task: 1,
            epoch,
            staging_root: &root,
            resume: None,
        };
        if !command {
            let changed = Policy {
                discovery,
                transport,
                seed: Seed::UntilStopped,
                upload_bytes_per_second: rate,
            };
            assert!(matches!(
                backend.resume_seed(&manifest, next(2), changed, &published, open()?),
                Err(Error::Blocked)
            ));
        }
        let result = backend.resume_seed(&manifest, next(2), policy, &published, open()?);
        if which == "--seed-spent" {
            assert!(matches!(result, Err(Error::Blocked)));
            println!("blocked");
            return Ok(());
        }
        let mut session = result?;
        report_seed(session.seed_policy());
        assert!(matches!(session.run(2), Err(Error::Blocked)));
        watch_seed(&mut *session, &root, &published, which)?;
        session.shutdown()?;
        println!("staged");
        return Ok(());
    }
    let mut session = backend.prepare(
        &manifest,
        choose(if subset { vec![1] } else { all.clone() }),
        grant,
        policy,
    )?;
    if discovery == Discovery::LabSeed && !raw.starts_with(b"magnet:") {
        let next = backend.inspect(&raw, &limits)?;
        let other = tempfile::tempdir_in(".").map_err(|_| Error::Storage)?;
        let other = other.path().canonicalize().map_err(|_| Error::Storage)?;
        for (task, staging_root) in [(1, &other), (2, &root)] {
            assert!(matches!(
                backend.prepare(
                    &next,
                    choose(all.clone()),
                    Grant {
                        task,
                        epoch: 2,
                        staging_root,
                        resume: None
                    },
                    Policy {
                        discovery: Discovery::LabSeed,
                        transport: Transport::Tcp,
                        seed: Seed::Off,
                        upload_bytes_per_second: None
                    }
                ),
                Err(Error::Blocked)
            ));
        }
    }
    assert!(matches!(session.run(0), Err(Error::Blocked)));
    assert!(matches!(
        session.select_paused(choose(vec![0, 0])),
        Err(Error::Invalid)
    ));
    assert!(matches!(session.sample()?.state, State::Paused));
    for expanded in if subset {
        vec![false, true]
    } else {
        vec![true]
    } {
        if expanded && subset {
            session.select_paused(choose(all.clone()))?;
        }
        let wanted = if expanded {
            manifest.files.iter().map(|f| f.bytes).sum()
        } else {
            manifest.files[1].bytes
        };
        File::create_new(if expanded { "expanded" } else { "selected" })
            .map_err(|_| Error::Storage)?;
        if pause_wait {
            session.run(1)?;
            session.pause()?;
            std::thread::sleep(Duration::from_millis(1200));
            let idle = session.sample()?;
            assert!(matches!(idle.state, State::Paused));
            assert_eq!(idle.peers, 0);
            assert_eq!(idle.verified_selected, 0);
            assert!(matches!(session.run(0), Err(Error::Blocked)));
            println!("paused");
        }
        let started = Instant::now();
        let mut stalled = false;
        session.run(1)?;
        assert!(matches!(
            session.select_paused(choose(all.clone())),
            Err(Error::Blocked)
        ));
        assert!(matches!(session.checkpoint(), Err(Error::Blocked)));
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let progress = session.sample()?;
            if (rate.is_none() && progress.uploaded != 0)
                || progress.verified_selected > wanted
                || Instant::now() >= deadline
            {
                return Err(Error::Unconfirmed);
            }
            if matches!(progress.state, State::Stalled(Stall::NoCandidates)) && !stalled {
                assert_eq!(progress.peers, 0);
                println!(
                    "no-candidates {} {}",
                    started.elapsed().as_millis(),
                    progress.verified_selected
                );
                stalled = true;
            }
            if pause_upload && std::path::Path::new("pause-upload").exists() {
                assert_eq!(progress.verified_selected, 1 << 18);
                session.pause()?;
                session.pause()?;
                let before = session.sample()?;
                assert!(matches!(before.state, State::Paused));
                assert_eq!(before.uploaded, 1 << 18);
                assert_eq!(before.peers, 0);
                std::thread::sleep(Duration::from_millis(1200));
                assert_eq!(session.sample()?.uploaded, before.uploaded);
                assert!(matches!(session.run(0), Err(Error::Blocked)));
                session.run(1)?;
                println!("resumed {}", before.uploaded);
                pause_upload = false;
                continue;
            }
            if matches!(progress.state, State::Verified) && progress.verified_selected == wanted {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if rate.is_some() {
            // Let the independent peer challenge a fully verified, still running owner.
            File::create_new("verified").map_err(|_| Error::Storage)?;
            std::thread::sleep(Duration::from_secs(1));
            assert!(matches!(session.sample()?.state, State::Verified));
        }
        session.pause()?;
        assert!(session.checkpoint()?.is_none());
        if rate.is_some() {
            println!("uploaded {}", session.sample()?.uploaded);
        }
        if !expanded {
            let path = manifest.files[1]
                .components
                .iter()
                .fold(root.clone(), |p, s| p.join(s));
            let mut file = File::open(path).map_err(|_| Error::Storage)?;
            let mut hash = Sha256::new();
            if io::copy(&mut file, &mut hash).map_err(|_| Error::Storage)? != wanted {
                return Err(Error::Storage);
            }
            println!("subset {:x}", hash.finalize());
        }
    }
    assert!(matches!(
        session.recheck(&AtomicBool::new(true)),
        Err(Error::Cancelled)
    ));
    if seeded {
        assert!(matches!(
            session.seed_read_only(&published),
            Err(Error::Blocked)
        ));
    }
    session.recheck(&cancel)?;
    if publish {
        report_seed(session.seed_policy());
        let name = &manifest.files[0].components[0];
        std::fs::create_dir(&published).map_err(|_| Error::Storage)?;
        let mut input = File::open(root.join(name)).map_err(|_| Error::Storage)?;
        let mut output = File::create_new(published.join(name)).map_err(|_| Error::Storage)?;
        let mut buffer = [0; 65536];
        loop {
            let count = input.read(&mut buffer).map_err(|_| Error::Storage)?;
            if count == 0 {
                break;
            }
            io::Write::write_all(&mut output, &buffer[..count]).map_err(|_| Error::Storage)?;
        }
        output.sync_all().map_err(|_| Error::Storage)?;
        drop(output);
        println!("published");
        match session.start_published_seed(&published)? {
            Some(Stop::Disabled) if !seeded => {
                assert!(matches!(
                    session.seed_read_only(&published),
                    Err(Error::Unsupported)
                ));
                let sample = session.sample()?;
                assert!(matches!(sample.state, State::Paused));
                assert_eq!(sample.peers, 0);
                println!(
                    "stopped disabled {} {}",
                    sample.uploaded, sample.seed_seconds
                );
            }
            None if seeded => {
                assert!(matches!(session.run(1), Err(Error::Blocked)));
                assert!(matches!(
                    session.seed_read_only(&published),
                    Err(Error::Blocked)
                ));
                watch_seed(&mut *session, &root, &published, which)?;
            }
            _ => return Err(Error::Unconfirmed),
        }
        if which == "--seed-collision" {
            let next = backend.inspect(&raw, &limits)?;
            let mut probe = || {
                backend.prepare(
                    &next,
                    choose(vec![0]),
                    Grant {
                        task: 2,
                        epoch: 1,
                        staging_root: &root,
                        resume: None,
                    },
                    Policy {
                        discovery,
                        transport,
                        seed: Seed::Off,
                        upload_bytes_per_second: None,
                    },
                )
            };
            assert!(matches!(probe(), Err(Error::Blocked)));
            session.shutdown()?;
            let mut successor = probe()?;
            successor.shutdown()?;
        }
    } else {
        assert!(matches!(
            session.seed_read_only(&published),
            Err(Error::Unsupported)
        ));
    }
    session.shutdown()?;
    session.shutdown()?;
    assert!(matches!(session.run(1), Err(Error::Blocked)));
    println!("staged");
    Ok(())
}

fn report_seed(seed: Seed) {
    match seed.limits() {
        None => println!("policy off"),
        Some([0, 0]) => println!("policy manual"),
        Some([seconds, ratio]) => println!("policy limited {seconds} {ratio}"),
    }
}

fn watch_seed(
    session: &mut dyn Session,
    root: &std::path::Path,
    published: &std::path::Path,
    which: &str,
) -> Result<(), Error> {
    let handoff = matches!(which, "--seed-owner-ratio" | "--seed-owner-time");
    let collision = which == "--seed-collision";
    let mut restarting = handoff
        || matches!(
            which,
            "--seed-restart" | "--seed-pause-stop" | "--seed-pause-change" | "--seed-resume-time"
        );
    let deadline = Instant::now() + Duration::from_secs(24);
    loop {
        let status = session.sample()?;
        if let State::SeedStopped(reason) = status.state {
            let reason = match reason {
                Stop::Manual => "manual",
                Stop::Time => "time",
                Stop::Ratio => "ratio",
                Stop::Changed => "changed",
                Stop::Disabled => return Err(Error::Unconfirmed),
            };
            println!(
                "stopped {reason} {} {}",
                status.uploaded, status.seed_seconds
            );
            break;
        }
        if !matches!(status.state, State::Seeding) || Instant::now() >= deadline {
            return Err(Error::Unconfirmed);
        }
        let requested = which == "--publish" && std::path::Path::new("pause-seed").exists();
        if requested || ((restarting || collision) && status.uploaded >= (1 << 18) + 3 * 16384) {
            session.pause()?;
            session.pause()?;
            let before = session.sample()?;
            assert!(matches!(before.state, State::Paused));
            assert_eq!(before.peers, 0);
            assert!(matches!(session.run(1), Err(Error::Blocked)));
            assert!(matches!(session.seed_read_only(root), Err(Error::Blocked)));
            println!("paused {}", before.uploaded);
            if collision {
                let older = File::options()
                    .read(true)
                    .write(true)
                    .open("seed-state")
                    .map_err(|_| Error::Storage)?;
                assert!(matches!(session.handoff_seed(older), Err(Error::Storage)));
                assert!(matches!(
                    session.seed_read_only(published),
                    Err(Error::Blocked)
                ));
                assert!(matches!(
                    session.sample()?.state,
                    State::SeedStopped(Stop::Manual)
                ));
                continue;
            }
            if handoff || requested {
                let state = File::create_new("seed-state").map_err(|_| Error::Storage)?;
                session.handoff_seed(state)?;
                assert!(matches!(
                    session.seed_read_only(published),
                    Err(Error::Blocked)
                ));
                assert!(matches!(session.sample(), Err(Error::Blocked)));
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(2200));
            let after = session.sample()?;
            assert_eq!(before.uploaded, after.uploaded);
            assert_eq!(before.seed_seconds, after.seed_seconds);
            if which == "--seed-pause-stop" {
                session.stop_seed()?;
            } else {
                session.seed_read_only(published)?;
            }
            assert!(matches!(
                session.seed_read_only(published),
                Err(Error::Blocked)
            ));
            restarting = false;
        }
        if (which == "--seed-manual" && status.uploaded > (1 << 18))
            || (matches!(which, "--publish" | "--resume-seed")
                && std::path::Path::new("stop-seed").exists())
        {
            session.stop_seed()?;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

fn main() -> Result<(), Error> {
    trial()
}
