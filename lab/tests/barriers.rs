use std::{sync::Arc, time::Duration};
use tempfile::tempdir;
use ve_lab::{fixture, spec};
use voodoo_engine::*;

struct NoSpace;
impl Observer for NoSpace {
    fn at(&self, point: Point) -> Result<()> {
        if point == Point::BeforeSync {
            return Err(Error::DiskFull);
        }
        Ok(())
    }
}

#[test]
fn api04_failed_drain_is_never_clean() {
    let dir = tempdir().unwrap();
    let mut e = Engine::create(
        dir.path(),
        Config {
            observer: Arc::new(NoSpace),
            ..Config::default()
        },
    )
    .unwrap();
    let id = e
        .submit(Envelope::new(Command::Add(spec(4097))).unwrap())
        .unwrap()
        .tasks[0];
    let l = e.lease(id).unwrap();
    e.deliver(l, fixture(0, l.length)).unwrap();
    // Joining and acknowledging the worker is exclusively the owner's job.
    let stop = Envelope::new(Command::Cancel(id)).unwrap();
    let pending = e.submit(stop.clone()).unwrap();
    let effect = pending.effect.unwrap();
    let wait = Duration::from_secs(5);
    assert_eq!(
        e.wait_effect(effect, wait),
        Ok(Outcome::Failed(Error::DiskFull))
    );
    assert_eq!(e.snapshot().tasks[0].durable, 0);
    assert!(matches!(
        e.shutdown(wait),
        Shutdown::Incomplete {
            cause: Error::DrainFailed,
            ..
        }
    ));
    assert_eq!(
        Engine::open(dir.path(), Config::default()).err(),
        Some(Error::ProfileLocked)
    );
    drop(e);
    let mut e = Engine::open(dir.path(), Config::default()).unwrap();
    assert_eq!(e.submit(stop), Ok(pending));
    assert_eq!(
        e.wait_effect(effect, wait),
        Ok(Outcome::Failed(Error::DiskFull))
    );
    assert_eq!(e.snapshot().tasks[0].phase, Phase::Blocked);
}

#[test]
fn api04_delayed_resolution_cannot_spend_a_new_lease() {
    let dir = tempdir().unwrap();
    let mut e = Engine::create(dir.path(), Config::default()).unwrap();
    let id = e
        .submit(Envelope::new(Command::Add(spec(1))).unwrap())
        .unwrap()
        .tasks[0];
    let resolving = e.lease(id).unwrap();
    e.submit(Envelope::new(Command::Pause(id)).unwrap())
        .unwrap();
    e.submit(Envelope::new(Command::Resume(id)).unwrap())
        .unwrap();
    let fresh = e.lease(id).unwrap();
    assert_eq!(
        e.source_failed(resolving, Error::Timeout),
        Err(Error::InvalidTransition)
    );
    assert_eq!(
        e.deliver(resolving, vec![42]),
        Err(Error::InvalidTransition)
    );
    assert_eq!(e.credits_used(), 1);
    e.deliver(fresh, fixture(0, 1)).unwrap();
    e.drain(Duration::from_secs(5)).unwrap();
    let p = e.finish(id).unwrap();
    assert_eq!(e.finish(id), Err(Error::InvalidTransition));
    assert_eq!(e.snapshot().tasks[0].result, Some(p));
}
