//! Exercise the real control channel with no native module or network access.
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use ve_lab::{bt::*, rasterbar::Rasterbar};

fn backend() -> Rasterbar {
    let python = if cfg!(windows) { "python" } else { "python3" };
    Rasterbar::new(
        python.into(),
        Path::new(env!("CARGO_MANIFEST_DIR")).join("bt_worker.py"),
        PathBuf::from("no-binding"),
    )
}

const RAW: &[u8] =
    b"d4:infod6:lengthi1e4:name1:x12:piece lengthi16384e6:pieces20:01234567890123456789ee";

fn limits() -> Limits {
    Limits {
        metadata_bytes: RAW.len(),
        files: 1,
        pieces: 1,
        path_bytes: 1,
        payload_bytes: 1,
    }
}

fn policy() -> Policy {
    Policy {
        discovery: Discovery::LabSeed,
        transport: Transport::Tcp,
        seed: Seed::Off,
        upload_bytes_per_second: None,
    }
}

#[test]
fn offline_boundaries() {
    let b = backend();
    let m = b.inspect(RAW, &limits()).unwrap();
    assert!(matches!(m.format, Format::V1));
    assert_eq!(m.files[0].components, ["x"]);
    assert_eq!(m.files[0].bytes, 1);
    assert!(!m.private && m.trackers.is_empty());
    assert_eq!(b.inspect(RAW, &limits()).unwrap().id, m.id);
    for smaller in [
        Limits {
            metadata_bytes: RAW.len() - 1,
            ..limits()
        },
        Limits {
            files: 0,
            ..limits()
        },
        Limits {
            pieces: 0,
            ..limits()
        },
        Limits {
            path_bytes: 0,
            ..limits()
        },
        Limits {
            payload_bytes: 0,
            ..limits()
        },
    ] {
        assert!(matches!(b.inspect(RAW, &smaller), Err(Error::Invalid)));
        assert!(b.admitted_digest().is_none());
    }
    assert!(matches!(
        b.inspect(&RAW[1..], &limits()),
        Err(Error::Invalid)
    ));
}

#[test]
fn shutdown_reply_cannot_mask_failed_exit() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("exit_failure.py");
    // Run the actual offline worker and fail only after its shutdown reply.
    std::fs::write(
        &script,
        b"import runpy, sys\nrunpy.run_path(sys.argv[1], run_name='__main__')\nsys.exit(1)\n",
    )
    .unwrap();
    let owner = Rasterbar::new(
        if cfg!(windows) { "python" } else { "python3" }.into(),
        script,
        Path::new(env!("CARGO_MANIFEST_DIR")).join("bt_worker.py"),
    );
    owner.inspect(RAW, &limits()).unwrap();
    // Replacing a pending inspection must first retire the previous worker.
    assert!(matches!(
        owner.inspect(RAW, &limits()),
        Err(Error::Unconfirmed)
    ));
    assert!(owner.admitted_digest().is_none());
}

#[test]
fn explicit_consent_and_revocation() {
    let mut b = backend();
    let cancel = AtomicBool::new(true);
    let caps = b.capabilities();
    assert!(caps.selection && caps.recheck && !caps.read_only_seed && !caps.private_isolation);
    assert!(matches!(
        b.resolve("magnet:?", &limits(), Discovery::LabSeed, &cancel),
        Err(Error::Cancelled)
    ));
    for d in [
        Discovery::Silent,
        Discovery::TrackerTiers,
        Discovery::Public {
            dht: false,
            pex: false,
        },
    ] {
        b.inspect(RAW, &limits()).unwrap();
        assert!(matches!(
            b.resolve("magnet:?", &limits(), d, &cancel),
            Err(Error::Blocked)
        ));
        assert!(b.admitted_digest().is_none());
    }
    for d in [
        Discovery::Tracker(0),
        Discovery::Public {
            dht: true,
            pex: false,
        },
    ] {
        assert!(matches!(
            b.resolve("magnet:?", &limits(), d, &cancel),
            Err(Error::Cancelled)
        ));
        assert!(b.admitted_digest().is_none());
    }
    assert_eq!(
        Discovery::LabSeed.authorize(Privacy::Private, 2),
        Err(Error::PrivateConflict)
    );
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn retain_unconfirmed_grants_until_process_exit() {
    // Let the parent clean up after Windows closes the quarantined handles.
    const KEY: &str = "VE_LAB_LEASE_TEST_PARENT";
    let Some(parent) = std::env::var_os(KEY) else {
        let parent = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "retain_unconfirmed_grants_until_process_exit"])
            .env(KEY, parent.path())
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(std::fs::read(parent.path().join("passed")).unwrap(), b"ok");
        parent.close().unwrap();
        return;
    };
    for mode in [
        "prepare",
        "drop",
        "missing",
        "exit",
        "stale",
        "extra",
        "duplicate",
        "reopen",
        "clean",
    ] {
        let dir = tempfile::tempdir_in(&parent).unwrap();
        let stage = dir.path().canonicalize().unwrap().join("stage");
        let other = stage.with_file_name("other");
        std::fs::create_dir(&stage).unwrap();
        std::fs::create_dir(&other).unwrap();
        let script = dir.path().join("offline.py");
        // Keep real admission and framing, with no module or network access.
        std::fs::write(
            &script,
            format!(
                r#"
import runpy, sys
from pathlib import Path
w = runpy.run_path(sys.argv[1])
w["admit"]()
prepare = w["receive"]()
if prepare["op"] == "shutdown":
    w["reply"](retired=8)
    sys.exit(0)
mode = "{mode}"
if mode == "prepare":
    sys.exit(0)
if mode == "reopen" and "history" in prepare:
    Path(__file__).with_name("reopened").touch(exist_ok=False)
    sys.exit(0)
w["reply"](staging_id="a"*64)
if mode == "stale":
    assert w["receive"]()["op"] == "run"
    w["reply"]()
    assert w["receive"]()["op"] == "pause"
    w["reply"]()
    # Duplicate the pause reply, then exit cleanly without a terminal reply.
    w["reply"]()
if mode == "reopen":
    assert w["receive"]()["op"] == "recheck"
    w["reply"](read=None)
    assert w["receive"]()["op"] == "seed"
    w["reply"]()
    assert w["receive"]()["op"] == "stop_seed"
    w["reply"]()
    assert w["receive"]()["op"] == "seed_sample"
    w["reply"](staging_id="a"*64, file_id="b"*64, uploaded=1, elapsed=2,
               peers=0, state="manual")
assert w["receive"]()["op"] == "shutdown"
if mode == "duplicate":
    print('{{"retired":0,"retired":8}}', flush=True)
elif mode not in ("missing", "stale"):
    w["reply"](retired=8)
if mode == "extra":
    w["reply"]()
sys.exit(int(mode == "exit"))
"#
            ),
        )
        .unwrap();
        let new_owner = || {
            Rasterbar::new(
                if cfg!(windows) { "python" } else { "python3" }.into(),
                script.clone(),
                Path::new(env!("CARGO_MANIFEST_DIR")).join("bt_worker.py"),
            )
        };
        let prepare = |b: &mut Rasterbar, task, epoch, root: &Path| {
            let m = b.inspect(RAW, &limits()).unwrap();
            b.prepare(
                &m,
                Selection {
                    manifest: m.id,
                    files: vec![0],
                },
                Grant {
                    task,
                    epoch,
                    staging_root: root,
                    resume: None,
                },
                policy(),
            )
        };
        let mut b = new_owner();
        let session = if mode == "reopen" {
            seed_session(&mut b, &stage)
        } else {
            prepare(&mut b, 1, 1, &stage)
        };
        match mode {
            "prepare" => assert!(matches!(session, Err(Error::Unconfirmed))),
            "drop" => drop(session.unwrap()),
            "clean" => session.unwrap().shutdown().unwrap(),
            _ => {
                let mut s = session.unwrap();
                if mode == "stale" {
                    s.run(1).unwrap();
                } else if mode == "reopen" {
                    s.recheck(&AtomicBool::new(false)).unwrap();
                    s.seed_read_only(&other).unwrap();
                    s.pause().unwrap();
                    assert!(matches!(s.sample().unwrap().state, State::Paused));
                    assert_eq!(s.seed_read_only(&other), Err(Error::Unconfirmed));
                    assert!(dir.path().join("reopened").is_file());
                }
                assert_eq!(s.shutdown(), Err(Error::Unconfirmed));
                assert_eq!(s.shutdown(), Err(Error::Unconfirmed));
            }
        }
        if mode != "clean" {
            assert!(matches!(prepare(&mut b, 1, 2, &other), Err(Error::Blocked)));
        }
        drop(b);
        let successor = prepare(&mut new_owner(), 2, 1, &stage);
        if mode == "clean" {
            successor.unwrap().shutdown().unwrap();
        } else {
            assert!(matches!(successor, Err(Error::Blocked)));
        }
        let _ = dir.keep();
    }
    std::fs::File::create_new(Path::new(&parent).join("passed"))
        .and_then(|mut file| std::io::Write::write_all(&mut file, b"ok"))
        .unwrap();
}

#[cfg(any(windows, target_os = "linux"))]
fn seed_session(b: &mut Rasterbar, stage: &Path) -> Result<Box<dyn Session>, Error> {
    let raw = format!(
        "d8:announce31:http://127.0.0.1:19082/announce4:infod6:lengthi49152e4:name1:x12:piece lengthi16384e6:pieces60:{}ee",
        "a".repeat(60)
    );
    let m = b.inspect(
        raw.as_bytes(),
        &Limits {
            metadata_bytes: raw.len(),
            pieces: 3,
            payload_bytes: 49_152,
            ..limits()
        },
    )?;
    b.prepare(
        &m,
        Selection {
            manifest: m.id,
            files: vec![0],
        },
        Grant {
            task: 1,
            epoch: 1,
            staging_root: stage,
            resume: None,
        },
        Policy {
            discovery: Discovery::Tracker(0),
            seed: Seed::UntilStopped,
            upload_bytes_per_second: std::num::NonZeroU64::new(65536),
            ..policy()
        },
    )
}

#[test]
fn pending_magnet_belongs_to_one_owner_and_generation() {
    let mut a = backend();
    let mut b = backend();
    let uri = "magnet:?xt=urn:btih:0000000000000000000000000000000000000000";
    let stale = a.stage_magnet(uri).unwrap();
    let source = a.stage_magnet(uri).unwrap();
    let foreign = b.stage_magnet(uri).unwrap();
    let cancel = AtomicBool::new(true);
    for other in [&stale, &foreign] {
        assert!(matches!(
            a.approve_magnet(other, &limits(), Discovery::Tracker(0), &cancel),
            Err(Error::Blocked)
        ));
    }
    assert!(matches!(
        a.approve_magnet(&source, &limits(), Discovery::Tracker(0), &cancel),
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        a.approve_magnet(&source, &limits(), Discovery::Tracker(0), &cancel),
        Err(Error::Blocked)
    ));
    b.inspect(RAW, &limits()).unwrap();
    let digest = b.admitted_digest().unwrap();
    assert!(matches!(
        b.approve_magnet(&foreign, &limits(), Discovery::LabSeed, &cancel),
        Err(Error::Blocked)
    ));
    assert_eq!(b.admitted_digest(), Some(digest));
    assert!(matches!(
        b.stage_magnet(&"x".repeat(4097)),
        Err(Error::Invalid)
    ));
    assert!(b.admitted_digest().is_none());
}

#[test]
fn read_only_seed_requires_a_positive_rate() {
    let mut b = backend();
    let raw = b"d8:announce31:http://127.0.0.1:19082/announce4:infod6:lengthi1e4:name1:x12:piece lengthi16384e6:pieces20:01234567890123456789ee";
    let m = b
        .inspect(
            raw,
            &Limits {
                metadata_bytes: raw.len(),
                ..limits()
            },
        )
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("unopened");
    for seed in [
        Seed::UntilStopped,
        Seed::Ratio(std::num::NonZeroU32::new(1).unwrap()),
    ] {
        let selection = Selection {
            manifest: m.id,
            files: vec![0],
        };
        let grant = Grant {
            task: 1,
            epoch: 1,
            staging_root: &root,
            resume: None,
        };
        let mut p = policy();
        p.discovery = Discovery::Tracker(0);
        p.seed = seed;
        assert!(matches!(
            b.prepare(&m, selection, grant, p),
            Err(Error::Unsupported)
        ));
        assert!(!root.exists());
    }
}

#[test]
fn positive_upload_requires_a_fresh_reservable_file() {
    let mut b = backend();
    let tracker = "http://127.0.0.1:19082/announce";
    for count in 1..=3 {
        let size = count * 16384;
        let raw = format!(
            "d8:announce{}:{tracker}4:infod6:lengthi{size}e4:name1:x12:piece lengthi16384e6:pieces{}:{}ee",
            tracker.len(),
            count * 20,
            "a".repeat(count * 20),
        );
        let m = b
            .inspect(
                raw.as_bytes(),
                &Limits {
                    metadata_bytes: raw.len(),
                    pieces: count,
                    payload_bytes: size as u64,
                    ..limits()
                },
            )
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let missing = root.join("missing");
        std::fs::write(root.join("x"), b"existing").unwrap();
        let mut p = policy();
        p.discovery = Discovery::Tracker(0);
        p.upload_bytes_per_second = std::num::NonZeroU64::new(65536);
        let grant = Grant {
            task: 1,
            epoch: 1,
            staging_root: if count == 3 { &root } else { &missing },
            resume: None,
        };
        let selection = Selection {
            manifest: m.id,
            files: vec![0],
        };
        assert!(matches!(
            b.prepare(&m, selection, grant, p),
            Err(Error::Unsupported)
        ));
        assert_eq!(std::fs::read(root.join("x")).unwrap(), b"existing");
        assert!(!missing.exists());
        assert!(b.admitted_digest().is_some());
    }
}

#[test]
fn reject_before_opening_a_grant() {
    let mut b = backend();
    let m = b.inspect(RAW, &limits()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("not-created");
    let grant = || Grant {
        task: 1,
        epoch: 1,
        staging_root: &missing,
        resume: None,
    };
    let select = |files| Selection {
        manifest: m.id,
        files,
    };
    let mut changed = m.clone();
    changed.files[0].components[0] = "changed".into();
    assert!(matches!(
        b.prepare(&changed, select(vec![0]), grant(), policy()),
        Err(Error::Invalid)
    ));
    for ids in [vec![], vec![0, 0], vec![1]] {
        assert!(matches!(
            b.prepare(&m, select(ids), grant(), policy()),
            Err(Error::Invalid)
        ));
    }
    for discovery in [
        Discovery::Silent,
        Discovery::Tracker(0),
        Discovery::TrackerTiers,
    ] {
        assert!(matches!(
            b.prepare(
                &m,
                select(vec![0]),
                grant(),
                Policy {
                    discovery,
                    ..policy()
                }
            ),
            Err(Error::Blocked)
        ));
    }
    for p in [
        Policy {
            seed: Seed::UntilStopped,
            ..policy()
        },
        Policy {
            upload_bytes_per_second: std::num::NonZeroU64::new(1),
            ..policy()
        },
    ] {
        assert!(matches!(
            b.prepare(&m, select(vec![0]), grant(), p),
            Err(Error::Unsupported)
        ));
    }
    assert!(matches!(
        b.prepare(
            &m,
            select(vec![0]),
            grant(),
            Policy {
                discovery: Discovery::Silent,
                ..policy()
            }
        ),
        Err(Error::Blocked)
    ));
    assert!(!missing.exists());
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn reject_untrusted_existing_entries() {
    let mut b = backend();
    let m = b.inspect(RAW, &limits()).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    // Resolve only the test parent before creating any untrusted entry.
    // Otherwise an alias in TEMP can mask every rejection below.
    let parent = tmp.path().canonicalize().unwrap();
    let root = parent.join("payload");
    std::fs::create_dir(&root).unwrap();
    let foreign = parent.join("foreign");
    std::fs::write(&foreign, b"z").unwrap();

    let mut rejected = |root: &Path| {
        assert!(matches!(
            b.prepare(
                &m,
                Selection {
                    manifest: m.id,
                    files: vec![0]
                },
                Grant {
                    task: 1,
                    epoch: 1,
                    staging_root: root,
                    resume: None
                },
                policy()
            ),
            Err(Error::Storage)
        ));
    };
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let invalid = tmp.path().join(std::ffi::OsStr::from_bytes(b"\xff"));
        std::fs::create_dir(&invalid).unwrap();
        rejected(&invalid);
    }
    rejected(&foreign);
    let path = root.join("x");
    std::fs::hard_link(&foreign, &path).unwrap();
    rejected(&root);
    std::fs::remove_file(&path).unwrap();
    #[cfg(target_os = "linux")]
    {
        std::os::unix::fs::symlink(&foreign, &path).unwrap();
        rejected(&root);
        std::fs::remove_file(&path).unwrap();
    }
    #[cfg(windows)]
    {
        let junction = parent.join("junction");
        let nested = root.join("nested");
        let outside = parent.join("outside");
        std::fs::create_dir(&nested).unwrap();
        std::fs::create_dir(&outside).unwrap();
        for (link, target) in [(&junction, &root), (&path, &outside)] {
            assert!(
                std::process::Command::new("cmd.exe")
                    .args(["/d", "/c", "mklink", "/J"])
                    .arg(link)
                    .arg(target)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
            if link == &junction {
                rejected(link);
                rejected(&link.join("nested"));
                std::fs::remove_dir(&nested).unwrap();
            } else {
                rejected(&root);
            }
            std::fs::remove_dir(link).unwrap();
        }
        assert!(outside.is_dir());
    }
    std::fs::write(&path, b"zz").unwrap();
    rejected(&root);
    assert_eq!(std::fs::read(&foreign).unwrap(), b"z");
}
