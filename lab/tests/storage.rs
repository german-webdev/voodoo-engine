use std::{
    fs,
    io::{Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tempfile::{TempDir, tempdir};
use ve_lab::*;
use voodoo_engine::*;
const WAIT: Duration = Duration::from_secs(10);

fn setup(observer: impl Observer + 'static) -> (TempDir, Engine) {
    let temp = tempdir().unwrap();
    let engine = Engine::create(
        temp.path(),
        Config {
            observer: Arc::new(observer),
            ..Config::default()
        },
    )
    .unwrap();
    (temp, engine)
}
fn add(e: &mut Engine, s: TaskSpec) -> Id {
    e.submit(Envelope::new(Command::Add(s)).unwrap())
        .unwrap()
        .tasks[0]
}
fn deliver(e: &mut Engine, id: Id) {
    let l = e.lease(id).unwrap();
    e.deliver(l, fixture(l.offset, l.length)).unwrap();
}
fn payload(d: &Path) -> PathBuf {
    fs::read_dir(d.join("out-0"))
        .unwrap()
        .flatten()
        .find(|f| f.file_name().to_string_lossy().starts_with(".ve-"))
        .unwrap()
        .path()
        .join("payload")
}
fn open(d: &TempDir) -> Engine {
    Engine::open(d.path(), Config::default()).unwrap()
}

#[test]
fn fs01_components() {
    for name in [
        "",
        ".",
        "..",
        "../x",
        r"a\b",
        "a/b",
        "a%2fb",
        "a%5Cb",
        r"\\host",
        "a:s",
        "x\0",
        "NUL.txt",
        "nul .log",
        "COM¹",
        "LPT².b",
        "a ",
        "a.",
        "x\u{202e}gpj",
        "e\u{301}",
        "conin$",
        "a\nb",
    ] {
        assert_eq!(validate_name(name), Err(Error::UnsafePath), "{name:?}");
    }
    for i in 0..=255 {
        for c in ["\\", "/", "%", ":", "\u{2067}"] {
            assert!(validate_name(&format!("{i}{c}b")).is_err());
        }
    }
    assert!(validate_name(&"я".repeat(128)).is_err());
    assert!(validate_name("архив.tar.xz").is_ok());
}
#[test]
fn fs01_hardlink_replacement() {
    let (d, mut e) = setup(());
    let id = add(&mut e, spec(4097));
    let l = e.lease(id).unwrap();
    let file = payload(d.path());
    let control = d.path().join("sentinel");
    fs::write(&control, b"untouched").unwrap();
    fs::remove_file(&file).unwrap();
    fs::hard_link(&control, &file).unwrap();
    e.deliver(l, fixture(0, l.length)).unwrap();
    e.drain(WAIT).unwrap();
    assert_eq!(e.snapshot().tasks[0].error, Some(Error::UnsafePath));
    assert_eq!(fs::read(control).unwrap(), b"untouched");
}
#[cfg(windows)]
#[test]
fn fs01_sharing_violation() {
    use std::os::windows::fs::OpenOptionsExt;
    let (d, mut e) = setup(());
    let id = add(&mut e, spec(4097));
    let l = e.lease(id).unwrap();
    let _busy = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(payload(d.path()))
        .unwrap();
    e.deliver(l, fixture(0, l.length)).unwrap();
    e.drain(WAIT).unwrap();
    assert_eq!(e.snapshot().tasks[0].error, Some(Error::SharingViolation));
}
#[cfg(target_os = "linux")]
#[test]
fn fs01_link_parent() {
    let (d, mut e) = setup(());
    let outside = tempdir().unwrap();
    let id = add(&mut e, spec(1));
    let l = e.lease(id).unwrap();
    let parent = d.path().join("out-0");
    fs::rename(&parent, d.path().join("moved")).unwrap();
    std::os::unix::fs::symlink(outside.path(), &parent).unwrap();
    e.deliver(l, fixture(0, 1)).unwrap();
    e.drain(WAIT).unwrap();
    assert_eq!(e.snapshot().tasks[0].phase, Phase::Blocked);
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
}

#[test]
fn fs02_first_gap_ask_and_exhaustion() {
    assert_eq!(
        numbered("archive.tar.xz", false, 2).unwrap(),
        "archive (2).tar.xz"
    );
    assert_eq!(numbered("noext", false, 1).unwrap(), "noext (1)");
    assert_eq!(numbered("tree.v1", true, 1).unwrap(), "tree.v1 (1)");
    let (dir, mut e) = setup(());
    let out = dir.path().join("out-0");
    for i in [0, 1, 3] {
        fs::write(
            out.join(numbered("архив.tar.xz", false, i).unwrap()),
            b"keep",
        )
        .unwrap();
    }
    let mut task = spec(0);
    task.layout = Layout::Archive;
    let a = add(&mut e, task.clone());
    let b = add(&mut e, task.clone());
    assert_eq!(e.finish(a).unwrap().copy, 2);
    assert_eq!(e.finish(b).unwrap().copy, 4);
    let path = e.inspect_local(a).unwrap();
    assert_eq!(path, out.join("архив (2).tar.xz"));
    task.conflict = Conflict::Ask;
    let c = add(&mut e, task.clone());
    assert_eq!(e.finish(c), Err(Error::ExistingTarget));
    for i in 5..100 {
        fs::write(
            out.join(numbered("архив.tar.xz", false, i).unwrap()),
            b"keep",
        )
        .unwrap();
    }
    task.conflict = Conflict::KeepBoth;
    let d = add(&mut e, task);
    assert_eq!(e.finish(d), Err(Error::ExistingTarget));
    drop(e);
    let e = open(&dir);
    assert_eq!(e.inspect_local(a).unwrap(), path);
    assert_eq!(fs::read(out.join("архив.tar.xz")).unwrap(), b"keep");
}

struct Race(PathBuf);
impl Observer for Race {
    fn at(&self, p: Point) -> Result<()> {
        if p == Point::BeforeRename && !self.0.exists() {
            fs::write(&self.0, b"foreign")?;
        }
        Ok(())
    }
}
#[test]
fn fs02_fs04_target_taken_during_publish() {
    let d = tempdir().unwrap();
    let target = d.path().join("out-0/sample.bin");
    let mut e = Engine::create(
        d.path(),
        Config {
            observer: Arc::new(Race(target.clone())),
            ..Config::default()
        },
    )
    .unwrap();
    let id = add(&mut e, spec(1));
    deliver(&mut e, id);
    e.drain(WAIT).unwrap();
    let result = e.finish(id).unwrap();
    assert_eq!(result.copy, 1);
    assert_eq!(fs::read(target).unwrap(), b"foreign");
    assert_eq!(
        fs::read(e.inspect_local(id).unwrap()).unwrap(),
        fixture(0, 1)
    );
    drop(e);
    assert_eq!(open(&d).snapshot().tasks[0].result, Some(result));
}

struct Fault(Point, Error);
impl Observer for Fault {
    fn at(&self, p: Point) -> Result<()> {
        if p == self.0 { Err(self.1) } else { Ok(()) }
    }
}
#[test]
fn fs03_failures_preserve_checkpoint() {
    for (point, error) in [
        (Point::BeforeWrite, Error::DiskFull),
        (Point::ShortWrite, Error::Storage),
        (Point::AfterWrite, Error::Busy),
        (Point::BeforeSync, Error::Storage),
        (Point::AfterSync, Error::DiskFull),
        (Point::BeforeCheckpoint, Error::Storage),
    ] {
        let (d, mut e) = setup(Fault(point, error));
        let id = add(&mut e, spec(4097));
        deliver(&mut e, id);
        let result = e.drain(WAIT);
        if point == Point::BeforeCheckpoint {
            assert_eq!(result, Err(error));
            assert!(matches!(e.shutdown(WAIT), Shutdown::Incomplete { .. }));
        } else {
            result.unwrap();
            assert_eq!(e.snapshot().tasks[0].error, Some(error));
        }
        assert_eq!(e.snapshot().tasks[0].durable, 0);
        drop(e);
        assert_eq!(open(&d).snapshot().tasks[0].durable, 0);
    }
}
#[test]
fn fs04_review_uncommitted_stage_is_preserved() {
    let (dir, mut e) = setup(());
    let id = add(&mut e, spec(1));
    let stage = dir
        .path()
        .join("out-0")
        .join(format!(".ve-{:032x}", u128::from_be_bytes(id.0)));
    fs::create_dir(&stage).unwrap();
    fs::write(stage.join("payload"), b"keep").unwrap();
    drop(e);
    let mut e = open(&dir);
    e.submit(Envelope::new(Command::Resume(id)).unwrap())
        .unwrap();
    deliver(&mut e, id);
    e.drain(WAIT).unwrap();
    e.finish(id).unwrap();
    assert_eq!(fs::read(stage.join("payload")).unwrap(), b"keep");
    assert_eq!(
        fs::read(e.inspect_local(id).unwrap()).unwrap(),
        fixture(0, 1)
    );
}

#[test]
fn fs04_review_reconcile_multiple_renames_once() {
    let (dir, mut e) = setup(Fault(Point::AfterRename, Error::Storage));
    let mut ids = Vec::new();
    for _ in 0..2 {
        let id = add(&mut e, spec(1));
        deliver(&mut e, id);
        e.drain(WAIT).unwrap();
        assert_eq!(e.finish(id), Err(Error::Storage));
        ids.push(id);
    }
    let cursor = e.snapshot().cursor;
    let shutdown = e.shutdown(WAIT);
    drop(e);
    let mut e = open(&dir);
    assert!(matches!(shutdown, Shutdown::Incomplete { .. }));
    for id in ids {
        assert_eq!(
            fs::read(e.inspect_local(id).unwrap()).unwrap(),
            fixture(0, 1)
        );
        assert_eq!(e.finish(id), Err(Error::InvalidTransition));
    }
    let expected = e.snapshot();
    drop(e);
    let e = open(&dir);
    assert_eq!(e.snapshot(), expected);
    let events = e.subscribe(cursor).unwrap();
    for t in expected.tasks {
        let p = t.result.unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|ev| ev.change == Change::Published(t.id, p))
                .count(),
            1
        );
    }
}

#[test]
fn fs04_review_retry_after_failed_rename() {
    let (dir, mut e) = setup(Fault(Point::BeforeRename, Error::SharingViolation));
    let id = add(&mut e, spec(1));
    deliver(&mut e, id);
    e.drain(WAIT).unwrap();
    assert_eq!(e.finish(id), Err(Error::SharingViolation));
    drop(e);
    let mut e = open(&dir);
    let t = &e.snapshot().tasks[0];
    assert_eq!((t.phase, t.durable), (Phase::Paused, 1));
    e.submit(Envelope::new(Command::Resume(id)).unwrap())
        .unwrap();
    e.finish(id).unwrap();
    assert_eq!(
        fs::read(e.inspect_local(id).unwrap()).unwrap(),
        fixture(0, 1)
    );
}

#[test]
fn api04_pending_cancel_survives_secret_loss() {
    let (dir, mut e) = setup(());
    let mut task = spec(1);
    task.secret = Some(e.prepare_input(vec![7]).unwrap());
    let id = add(&mut e, task);
    deliver(&mut e, id);
    let cancel = Envelope::new(Command::Cancel(id)).unwrap();
    let receipt = e.submit(cancel.clone()).unwrap();
    // Drop joins the worker, leaving the pending effect for recovery.
    drop(e);
    let mut e = open(&dir);
    assert_eq!(e.submit(cancel), Ok(receipt.clone()));
    assert_eq!(
        e.wait_effect(receipt.effect.unwrap(), WAIT),
        Ok(Outcome::Done)
    );
    let key = e.prepare_input(vec![8]).unwrap();
    assert_eq!(
        e.submit(Envelope::new(Command::ProvideSecret(id, key)).unwrap()),
        Err(Error::SecretRequired)
    );
    e.submit(Envelope::new(Command::ResumeAll).unwrap())
        .unwrap();
    assert_eq!(e.snapshot().tasks[0].phase, Phase::Canceled);
}

#[test]
fn sec01_review_secret_after_cancel_or_name_conflict() {
    for canceled in [true, false] {
        let (dir, mut e) = setup(());
        let original = dir.path().join("out-0/sample.bin");
        fs::write(&original, b"keep").unwrap();
        let mut task = spec(0);
        task.secret = Some(e.prepare_input(vec![7]).unwrap());
        task.conflict = if canceled {
            Conflict::KeepBoth
        } else {
            Conflict::Ask
        };
        let id = add(&mut e, task);
        if canceled {
            e.submit(Envelope::new(Command::Cancel(id)).unwrap())
                .unwrap();
        } else {
            assert_eq!(e.finish(id), Err(Error::ExistingTarget));
        }
        drop(e);
        let mut e = open(&dir);
        let t = &e.snapshot().tasks[0];
        let command = if canceled {
            assert_eq!(t.phase, Phase::Canceled);
            Command::Retry(id)
        } else {
            assert_eq!(t.error, Some(Error::ExistingTarget));
            Command::ResolveConflict(id)
        };
        e.submit(Envelope::new(command).unwrap()).unwrap();
        assert_eq!(e.snapshot().tasks[0].error, Some(Error::SecretRequired));
        let key = e.prepare_input(vec![8]).unwrap();
        e.submit(Envelope::new(Command::ProvideSecret(id, key)).unwrap())
            .unwrap();
        assert_eq!(e.snapshot().tasks[0].phase, Phase::Paused);
        e.submit(Envelope::new(Command::Resume(id)).unwrap())
            .unwrap();
        assert_eq!(e.finish(id).unwrap().copy, 1);
        assert_eq!(fs::read(original).unwrap(), b"keep");
    }
}

#[test]
fn fs04_ambiguous_intent_and_missing_result() {
    for both in [true, false] {
        let (d, mut e) = setup(Fault(Point::AfterIntent, Error::Internal));
        let id = add(&mut e, spec(0));
        assert_eq!(e.finish(id), Err(Error::Internal));
        drop(e);
        if both {
            fs::write(d.path().join("out-0/sample.bin"), []).unwrap();
        } else {
            fs::remove_file(payload(d.path())).unwrap();
        }
        let t = open(&d).snapshot().tasks.remove(0);
        assert_eq!(t.error, Some(Error::RecoveryConflict));
        assert_eq!(t.result, None);
    }
    let (d, mut e) = setup(());
    let id = add(&mut e, spec(0));
    e.finish(id).unwrap();
    fs::remove_file(e.inspect_local(id).unwrap()).unwrap();
    drop(e);
    assert_eq!(
        open(&d).snapshot().tasks[0].error,
        Some(Error::MissingResult)
    );
}
#[test]
fn fs05_payload_and_store_corruption() {
    for mode in 0..3 {
        let (d, mut e) = setup(());
        let id = add(&mut e, spec(4097));
        deliver(&mut e, id);
        e.drain(WAIT).unwrap();
        drop(e);
        let p = payload(d.path());
        if mode == 2 {
            fs::rename(d.path().join("out-0"), d.path().join("missing")).unwrap();
        } else {
            let mut f = fs::OpenOptions::new().write(true).open(p).unwrap();
            let modified = f.metadata().unwrap().modified().unwrap();
            if mode == 0 {
                f.seek(SeekFrom::Start(123)).unwrap();
                f.write_all(&[0x91]).unwrap();
            } else {
                f.set_len(1).unwrap();
            }
            f.set_modified(modified).unwrap();
        }
        let e = open(&d);
        let t = &e.snapshot().tasks[0];
        assert_eq!((t.phase, t.durable), (Phase::Blocked, 0));
        drop(e);
        let mut e = open(&d);
        assert_eq!(&e.snapshot().tasks[0], t);
        assert_eq!(
            e.submit(Envelope::new(Command::Retry(id)).unwrap()),
            Err(Error::RecoveryConflict)
        );
        if mode == 2 {
            drop(e);
            fs::rename(d.path().join("missing"), d.path().join("out-0")).unwrap();
            let mut e = open(&d);
            assert_eq!(e.snapshot().tasks[0].durable, 4097);
            e.submit(Envelope::new(Command::Retry(id)).unwrap())
                .unwrap();
            e.finish(id).unwrap();
        }
    }
    for newer in [true, false] {
        let (d, e) = setup(());
        drop(e);
        let db = d.path().join("queue.db");
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(if newer {
            "PRAGMA user_version=9"
        } else {
            "UPDATE profile SET body=zeroblob(48)"
        })
        .unwrap();
        drop(conn);
        let old = fs::read(&db).unwrap();
        assert_eq!(
            Engine::open(d.path(), Config::default()).err(),
            Some(if newer {
                Error::SchemaTooNew
            } else {
                Error::CorruptStore
            })
        );
        assert_eq!(fs::read(db).unwrap(), old);
    }
}
#[test]
fn fs06_record_only_preserves_bytes() {
    let (d, mut e) = setup(());
    let id = add(&mut e, spec(4097));
    deliver(&mut e, id);
    e.drain(WAIT).unwrap();
    e.finish(id).unwrap();
    let result = e.inspect_local(id).unwrap();
    cmd_remove(&mut e, id);
    drop(e);
    assert!(open(&d).snapshot().tasks.is_empty());
    assert_eq!(fs::read(result).unwrap(), fixture(0, 4097));
}
fn cmd_remove(e: &mut Engine, id: Id) {
    e.submit(Envelope::new(Command::RemoveRecord(id)).unwrap())
        .unwrap();
}
#[cfg(windows)]
#[test]
fn fs06_confirmation_is_bound_to_identity_and_revision() {
    let (d, mut e) = setup(());
    let id = add(&mut e, spec(4097));
    deliver(&mut e, id);
    e.drain(WAIT).unwrap();
    e.finish(id).unwrap();
    let result = e.inspect_local(id).unwrap();
    let stale = e.preview_delete(id).unwrap();
    e.submit(Envelope::new(Command::PauseAll).unwrap()).unwrap();
    assert_eq!(e.confirm_delete(stale.token), Err(Error::StaleRevision));
    let preview = e.preview_delete(id).unwrap();
    fs::write(&result, vec![0; 4097]).unwrap();
    assert_eq!(e.confirm_delete(preview.token), Err(Error::HashMismatch));
    assert_eq!(e.confirm_delete(preview.token), Err(Error::Denied));
    assert_eq!(fs::read(&result).unwrap(), vec![0; 4097]);
    fs::write(&result, fixture(0, 4097)).unwrap();
    let token = e.preview_delete(id).unwrap().token;
    drop(e);
    let mut e = open(&d);
    assert_eq!(e.confirm_delete(token), Err(Error::Denied));
    let adjacent = result.with_extension("other");
    fs::write(&adjacent, b"stay").unwrap();
    let fresh = e.preview_delete(id).unwrap();
    e.confirm_delete(fresh.token).unwrap();
    assert!(!result.exists());
    assert_eq!(fs::read(adjacent).unwrap(), b"stay");
    assert!(e.snapshot().tasks.is_empty());
}
#[cfg(windows)]
#[test]
fn fs01_junction_parent() {
    use std::os::windows::process::CommandExt;
    let (d, mut e) = setup(());
    let control = tempdir().unwrap();
    let marker = control.path().join("sentinel");
    fs::write(&marker, b"stay").unwrap();
    let id = add(&mut e, spec(1));
    let l = e.lease(id).unwrap();
    let parent = d.path().join("out-0");
    fs::rename(&parent, d.path().join("moved")).unwrap();
    let status=std::process::Command::new("powershell.exe")
        .creation_flags(0x08000000)
        .env("VE_PARENT",&parent).env("VE_CONTROL",control.path())
        .args(["-NonInteractive","-NoProfile","-Command","New-Item -ItemType Junction -Path $env:VE_PARENT -Target $env:VE_CONTROL -ErrorAction Stop | Out-Null"])
        .status().unwrap();
    assert!(status.success());
    e.deliver(l, fixture(0, 1)).unwrap();
    e.drain(WAIT).unwrap();
    assert_eq!(e.snapshot().tasks[0].error, Some(Error::UnsafePath));
    assert_eq!(fs::read(marker).unwrap(), b"stay");
    assert_eq!(fs::read_dir(control.path()).unwrap().count(), 1);
    fs::remove_dir(parent).unwrap();
}
#[test]
fn fs03_wrong_byte_is_never_published() {
    let (d, mut e) = setup(());
    let id = add(&mut e, spec(4097));
    let l = e.lease(id).unwrap();
    let mut data = fixture(0, l.length);
    data[4096] ^= 1;
    e.deliver(l, data).unwrap();
    e.drain(WAIT).unwrap();
    assert_eq!(e.finish(id), Err(Error::HashMismatch));
    assert!(!d.path().join("out-0/sample.bin").exists());
}
#[test]
fn sec01_no_secrets_in_state_or_events() {
    let markers = [
        "secret-host-718",
        "opaque-query-423",
        "passkey-624",
        "file-name-753",
        "header-934",
        "private-path-558",
        "exception-523",
        "%73%65%63%72%65%74",
        "c2VjcmV0",
    ];
    let (d, mut e) = setup(());
    let cursor = e.snapshot().cursor;
    let mut task = spec(0);
    task.secret = Some(e.prepare_input(markers.join("|").into_bytes()).unwrap());
    let id = add(&mut e, task);
    let mut bytes = serde_json::to_vec(&e.subscribe(cursor).unwrap()).unwrap();
    bytes.extend(format!("{:?}", e.snapshot()).bytes());
    for name in ["queue.db", "queue.db-wal"] {
        bytes.extend(fs::read(d.path().join(name)).unwrap());
    }
    for marker in markers {
        assert!(!bytes.windows(marker.len()).any(|x| x == marker.as_bytes()));
    }
    drop(e);
    let mut e = open(&d);
    assert_eq!(e.snapshot().tasks[0].error, Some(Error::SecretRequired));
    assert_eq!(e.lease(id), Err(Error::InvalidTransition));
    let key = e.prepare_input(b"fresh input".to_vec()).unwrap();
    e.submit(Envelope::new(Command::ProvideSecret(id, key)).unwrap())
        .unwrap();
    assert_eq!(e.snapshot().tasks[0].phase, Phase::Paused);
}
