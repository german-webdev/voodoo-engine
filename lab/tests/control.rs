use std::{
    sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tempfile::{TempDir, tempdir};
use ve_lab::*;
use voodoo_engine::*;
const WAIT: Duration = Duration::from_secs(10);

fn engine(config: Config) -> (TempDir, Engine) {
    let temp = tempdir().unwrap();
    let engine = Engine::create(temp.path(), config).unwrap();
    (temp, engine)
}
fn cmd(e: &mut Engine, c: Command) -> Receipt {
    e.submit(Envelope::new(c).unwrap()).unwrap()
}
fn queue(e: &mut Engine, n: u8) -> Vec<Id> {
    cmd(
        e,
        Command::AddBatch((0..n).map(|root| TaskSpec { root, ..spec(4097) }).collect()),
    )
    .tasks
}
fn view(e: &Engine, id: Id) -> TaskView {
    e.snapshot().tasks.into_iter().find(|t| t.id == id).unwrap()
}
fn active(e: &Engine) -> Vec<Id> {
    e.snapshot()
        .tasks
        .iter()
        .filter(|t| matches!(t.phase, Phase::Transferring | Phase::Stopping))
        .map(|t| t.id)
        .collect()
}

#[test]
fn api01_replay_revision_reset_and_atomic_batch() {
    let (dir, mut e) = engine(Config::default());
    let mut add = Envelope::new(Command::Add(spec(0))).unwrap();
    add.revision = Some(0);
    let r = e.submit(add.clone()).unwrap();
    let snap = e.snapshot();
    assert_eq!(e.submit(add.clone()), Ok(r.clone()));
    let mut changed = add.clone();
    changed.command = Command::PauseAll;
    assert_eq!(e.submit(changed.clone()), Err(Error::IdConflict));
    changed.request = Id::new().unwrap();
    assert_eq!(e.submit(changed.clone()), Err(Error::StaleRevision));
    changed.major = 2;
    assert_eq!(e.submit(changed), Err(Error::UnsupportedVersion));
    let mut invalid = spec(0);
    invalid.root = 8;
    assert_eq!(
        e.submit(Envelope::new(Command::AddBatch(vec![spec(0), invalid])).unwrap()),
        Err(Error::InvalidInput)
    );
    assert_eq!(e.snapshot(), snap);
    assert_eq!(
        e.subscribe(Cursor {
            incarnation: Id::new().unwrap(),
            ..snap.cursor
        }),
        Err(Error::ResetRequired)
    );
    drop(e);
    let mut e = Engine::open(dir.path(), Config::default()).unwrap();
    assert_eq!(e.submit(add).unwrap(), r);
    let mut stale = Envelope::new(Command::Pause(r.tasks[0])).unwrap();
    stale.version = Some(0);
    assert_eq!(e.submit(stale), Err(Error::StaleRevision));
    assert_eq!(
        e.subscribe(snap.cursor).unwrap().last().unwrap().after,
        e.snapshot()
    );
}

#[test]
fn api01_two_transports() {
    let payload = fixture(0, 4097);
    let mut cases = Vec::new();
    for cached in [false, true] {
        let (_dir, mut e) = engine(Config::default());
        let c = e.snapshot().cursor;
        let id = queue(&mut e, 1)[0];
        let l = e.lease(id).unwrap();
        let bytes = if cached {
            payload[l.offset as usize..][..l.length].to_vec()
        } else {
            fixture(l.offset, l.length)
        };
        e.deliver(l, bytes).unwrap();
        e.drain(WAIT).unwrap();
        e.finish(id).unwrap();
        let phases: Vec<_> = e
            .subscribe(c)
            .unwrap()
            .into_iter()
            .map(|event| {
                let t = &event.after.tasks[0];
                (t.phase, t.durable, t.error, t.result.map(|p| p.copy))
            })
            .collect();
        cases.push((capabilities(), phases, e.lease(id).unwrap_err()));
    }
    assert_eq!(cases[0], cases[1]);
}

#[test]
fn api01_history_10001() {
    let (_dir, mut e) = engine(Config::default());
    let c = e.snapshot().cursor;
    for i in 0..=HISTORY {
        cmd(
            &mut e,
            if i % 2 == 0 {
                Command::PauseAll
            } else {
                Command::ResumeAll
            },
        );
    }
    assert_eq!(e.subscribe(c), Err(Error::ResetRequired));
    let s = e.snapshot();
    cmd(&mut e, Command::ResumeAll);
    let events = e.subscribe(s.cursor).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].after, e.snapshot());
}

struct Gate(Barrier, Barrier);
impl Observer for Gate {
    fn at(&self, p: Point) -> Result<()> {
        if p == Point::BeforeSync {
            self.0.wait();
            self.1.wait();
        }
        Ok(())
    }
}
fn gated() -> (TempDir, Engine, Arc<Gate>) {
    let gate = Arc::new(Gate(Barrier::new(2), Barrier::new(2)));
    let (dir, e) = engine(Config {
        observer: gate.clone(),
        ..Config::default()
    });
    (dir, e, gate)
}
fn hold(e: &mut Engine, id: Id, gate: &Gate) -> Lease {
    let l = e.lease(id).unwrap();
    e.deliver(l, fixture(l.offset, l.length)).unwrap();
    gate.0.wait();
    l
}

#[test]
fn api02_admission_replacement_and_contraction() {
    let (_dir, mut e, gate) = gated();
    let ids = queue(&mut e, 5);
    let (a, b, c, x) = (ids[0], ids[1], ids[2], ids[4]);
    cmd(&mut e, Command::MoveBefore(c, ids[3]));
    assert_eq!(active(&e), vec![a, b]);
    assert_eq!(
        e.submit(
            Envelope::new(Command::StartNow {
                id: x,
                replace: None
            })
            .unwrap()
        ),
        Err(Error::NeedsVictim)
    );
    let mut replace = Envelope::new(Command::StartNow {
        id: x,
        replace: Some(b),
    })
    .unwrap();
    replace.revision = Some(0);
    assert_eq!(e.submit(replace.clone()), Err(Error::StaleRevision));
    hold(&mut e, b, &gate);
    replace.revision = Some(e.snapshot().cursor.revision);
    let r = e.submit(replace);
    let before = active(&e);
    gate.1.wait();
    let effect = r.unwrap().effect.unwrap();
    assert_eq!(before, vec![b, a]);
    assert_eq!(e.wait_effect(effect, WAIT), Ok(Outcome::Done));
    assert_eq!(active(&e), vec![a, x]);
    assert_eq!(view(&e, b).rank, Some(1));
    cmd(
        &mut e,
        Command::SetLimits(Limits {
            active: 1,
            bytes_per_second: None,
        }),
    );
    assert_eq!(active(&e), vec![a]);
}
#[test]
fn api02_starvation_bound() {
    let (_dir, mut e) = engine(Config::default());
    cmd(
        &mut e,
        Command::SetLimits(Limits {
            active: 1,
            bytes_per_second: None,
        }),
    );
    queue(&mut e, 1);
    let waiting = queue(&mut e, 1)[0];
    for i in 0..12 {
        let mut high = spec(0);
        high.priority = Priority::High;
        cmd(&mut e, Command::Add(high));
        let current = active(&e)[0];
        cmd(&mut e, Command::Cancel(current));
        if i < 10 {
            assert_ne!(active(&e), vec![waiting]);
        }
        if i == 10 {
            assert_eq!(active(&e), vec![waiting]);
        }
    }
}
#[test]
fn api02_review_fairness_with_a_high_priority_backlog() {
    for backlog in [11, 24] {
        let (_dir, mut e) = engine(Config::default());
        cmd(
            &mut e,
            Command::SetLimits(Limits {
                active: 1,
                bytes_per_second: None,
            }),
        );
        queue(&mut e, 1);
        let mut low = spec(0);
        low.priority = Priority::Low;
        let waiting = cmd(&mut e, Command::Add(low)).tasks[0];
        let mut high = spec(0);
        high.priority = Priority::High;
        cmd(&mut e, Command::AddBatch(vec![high.clone(); backlog]));
        for _ in 0..10 {
            let current = active(&e)[0];
            cmd(&mut e, Command::Cancel(current));
            cmd(&mut e, Command::Add(high.clone()));
        }
        let current = active(&e)[0];
        cmd(&mut e, Command::Cancel(current));
        assert_eq!(active(&e), vec![waiting]);
    }
}

#[test]
fn api02_review_new_position_supersedes_next() {
    for defer in [true, false] {
        let (_dir, mut e) = engine(Config::default());
        let ids = queue(&mut e, 4);
        let (a, b, c) = (ids[0], ids[2], ids[3]);
        cmd(&mut e, Command::MoveBefore(c, b));
        cmd(
            &mut e,
            if defer {
                Command::Defer(c)
            } else {
                Command::SetPriority(c, Priority::Low)
            },
        );
        assert_eq!(view(&e, b).rank, Some(1));
        cmd(&mut e, Command::Cancel(a));
        assert_eq!(view(&e, b).phase, Phase::Transferring);
    }
}

#[test]
fn api05_review_reject_zero_rate_atomically() {
    let (_dir, mut e) = engine(Config::default());
    let mut invalid = spec(1);
    invalid.bytes_per_second = Some(0);
    let snapshot = e.snapshot();
    for command in [
        Command::Add(invalid.clone()),
        Command::AddBatch(vec![spec(1), invalid]),
        Command::SetLimits(Limits {
            active: 1,
            bytes_per_second: Some(0),
        }),
    ] {
        assert_eq!(
            e.submit(Envelope::new(command).unwrap()),
            Err(Error::InvalidInput)
        );
        assert_eq!(e.snapshot(), snapshot);
    }
}

#[test]
fn api03_pause_restart_and_subscriber() {
    let (dir, mut e) = engine(Config::default());
    let ids = queue(&mut e, 4);
    let mut replica = e.snapshot();
    cmd(&mut e, Command::Pause(ids[1]));
    cmd(&mut e, Command::PauseAll);
    assert_eq!(e.shutdown(WAIT), Shutdown::Clean);
    let mut e = Engine::open(dir.path(), Config::default()).unwrap();
    assert!(active(&e).is_empty());
    cmd(&mut e, Command::StartOnly(ids[2]));
    assert_eq!(active(&e), vec![ids[2]]);
    cmd(&mut e, Command::ResumeAll);
    assert_eq!(
        cmd(&mut e, Command::ResumeAll).disposition,
        Disposition::NoChange
    );
    assert_eq!(active(&e), vec![ids[0], ids[2]]);
    assert!(view(&e, ids[1]).manual);
    let l = e.lease(ids[0]).unwrap();
    assert_eq!(e.source_failed(l, Error::Timeout), Err(Error::Timeout));
    for event in e.subscribe(replica.cursor).unwrap() {
        assert_eq!(replica.cursor.revision + 1, event.after.cursor.revision);
        replica = event.after;
    }
    assert_eq!(replica, e.snapshot());
    assert_eq!(view(&e, ids[0]).error, Some(Error::Timeout));
}
#[test]
fn api04_late_writes_and_incomplete_shutdown() {
    for mode in 0..4 {
        let (dir, mut e, gate) = gated();
        let id = queue(&mut e, 1)[0];
        let l = hold(&mut e, id, &gate);
        let receipt = e.submit(
            Envelope::new(match mode {
                0 => Command::Cancel(id),
                1 => Command::RemoveRecord(id),
                _ => Command::Pause(id),
            })
            .unwrap(),
        );
        let timeout = e.wait_effect(receipt.as_ref().unwrap().effect.unwrap(), Duration::ZERO);
        if mode == 2 {
            cmd(&mut e, Command::Resume(id));
        }
        let stop = if mode == 3 {
            Some(e.shutdown(Duration::ZERO))
        } else {
            None
        };
        let locked = Engine::open(dir.path(), Config::default()).err();
        gate.1.wait();
        assert_eq!(locked, Some(Error::ProfileLocked));
        assert_eq!(timeout, Err(Error::UnknownOutcome));
        assert_eq!(
            e.wait_effect(receipt.unwrap().effect.unwrap(), WAIT),
            Ok(Outcome::Done)
        );
        assert_eq!(e.deliver(l, vec![]), Err(Error::InvalidTransition));
        match mode {
            0 => {
                assert_eq!(view(&e, id).phase, Phase::Canceled);
                cmd(&mut e, Command::Retry(id));
                assert_eq!(view(&e, id).durable, 4097);
            }
            1 => assert!(e.snapshot().tasks.is_empty()),
            2 => assert_eq!(view(&e, id).epoch, l.epoch + 1),
            _ => assert_eq!(
                stop,
                Some(Shutdown::Incomplete {
                    pending: 1,
                    cause: Error::Timeout
                })
            ),
        }
        assert_eq!(e.shutdown(WAIT), Shutdown::Clean);
    }
}

#[derive(Default)]
struct Manual(AtomicU64);
impl Clock for Manual {
    fn millis(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}
#[test]
fn api05_backpressure_and_rates() {
    let clock = Arc::new(Manual::default());
    let (_dir, mut e) = engine(Config {
        clock: clock.clone(),
        writer_slots: 1,
        ..Config::default()
    });
    cmd(
        &mut e,
        Command::SetLimits(Limits {
            active: 2,
            bytes_per_second: Some(3 * MIB),
        }),
    );
    let mut task = spec(4 * MIB);
    task.bytes_per_second = Some(2 * MIB);
    let ids = cmd(&mut e, Command::AddBatch(vec![task.clone(), task])).tasks;
    for (index, count) in [(0, 8), (1, 4)] {
        for _ in 0..count {
            let l = e.lease(ids[index]).unwrap();
            assert_eq!(e.lease(ids[1 - index]), Err(Error::Busy));
            e.deliver(l, fixture(l.offset, l.length)).unwrap();
            e.drain(WAIT).unwrap();
        }
        assert_eq!(e.lease(ids[index]), Err(Error::Busy));
    }
    clock.0.store(30_000, Ordering::Relaxed);
    let old = e.lease(ids[0]).unwrap();
    for _ in 0..COMMANDS {
        e.enqueue(Envelope::new(Command::ResumeAll).unwrap())
            .unwrap();
    }
    assert_eq!(
        e.enqueue(Envelope::new(Command::ResumeAll).unwrap()),
        Err(Error::Busy)
    );
    e.enqueue(Envelope::new(Command::Pause(ids[0])).unwrap())
        .unwrap();
    e.dispatch().unwrap().unwrap();
    assert_eq!(e.credits_used(), 0);
    cmd(&mut e, Command::Resume(ids[0]));
    let fresh = e.lease(ids[0]).unwrap();
    assert_ne!(old.epoch, fresh.epoch);
    assert_eq!(e.deliver(old, vec![]), Err(Error::InvalidTransition));
    cmd(&mut e, Command::Cancel(ids[0]));
    assert_eq!(e.credits_used(), 0);
}
#[test]
fn api06_safe_errors_and_unknowns() {
    use Error::*;
    let cases = [
        InvalidInput,
        UnsupportedVersion,
        StaleRevision,
        Busy,
        Denied,
        SecretRequired,
        Timeout,
        Remote,
        Protocol,
        Identity,
        DiskFull,
        HashMismatch,
        Internal,
        CorruptStore,
    ];
    for (i, e) in cases.into_iter().enumerate() {
        let d = e.diagnostic();
        assert_eq!(d.class as usize, i);
        assert_eq!(d.retryable, d.action == Action::Retry);
    }
    let (_dir, mut engine) = engine(Config::default());
    let id = queue(&mut engine, 1)[0];
    let mut t = view(&engine, id);
    t.total = None;
    let v = serde_json::to_value(t).unwrap();
    for name in ["total", "peers", "rate"] {
        assert!(v[name].is_null());
    }
}
