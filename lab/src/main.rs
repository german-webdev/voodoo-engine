//! Subprocess for the crash lab. The parent owns a fresh private directory.
use std::{
    io::Write,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use ve_lab::*;
use voodoo_engine::*;

struct Fence {
    name: String,
    armed: AtomicBool,
}
impl Observer for Fence {
    fn at(&self, p: Point) -> Result<()> {
        if self.armed.load(Ordering::Acquire) && self.name == format!("{p:?}") {
            println!("FENCE {p:?}");
            std::io::stdout().flush().unwrap();
            loop {
                std::thread::park();
            }
        }
        Ok(())
    }
}
fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let [_, dir, action, kind, point] = args.as_slice() else {
        return Err(Error::InvalidInput);
    };
    let path = Path::new(dir);
    let fence = Arc::new(Fence {
        name: point.clone(),
        armed: AtomicBool::new(
            action == "open" || matches!(point.as_str(), "AfterCommit" | "AfterStageSync"),
        ),
    });
    let config = Config {
        observer: fence.clone(),
        ..Config::default()
    };
    let (length, pause) = match kind.as_str() {
        "tree" => (524288, 262144),
        "small" => (4097, 0),
        "file" => (LARGE, 5 * MIB),
        _ => return Err(Error::InvalidInput),
    };
    let mut engine = if action == "start" {
        Engine::create(path, config)?
    } else {
        Engine::open(path, config)?
    };
    let mut input = spec(length);
    if kind == "tree" {
        input.layout = Layout::TreeV1;
    }
    // Intentionally reuse the exact key, including after a lost Add response.
    let add = Envelope {
        major: API_MAJOR,
        request: Id([17; 16]),
        revision: Some(0),
        version: None,
        command: Command::Add(input),
    };
    let id = engine.submit(add)?.tasks[0];
    let view = engine.snapshot().tasks.remove(0);
    println!("STATE {:?} {}", view.phase, view.durable);
    let cursor = engine.snapshot().cursor;
    if action == "open" {
        return Ok(());
    }
    if view.phase != Phase::Completed {
        if action == "resume" {
            if view.phase != Phase::Paused {
                return Err(Error::InvalidTransition);
            }
            engine.submit(Envelope::new(Command::Resume(id))?)?;
            fence.armed.store(true, Ordering::Release);
        } else if action != "start" {
            return Err(Error::InvalidInput);
        }
        let end = if action == "start" { pause } else { length };
        while engine.snapshot().tasks[0].durable < end {
            let lease = engine.lease(id)?;
            let data = fixture(lease.offset, lease.length);
            engine.deliver(lease, data)?;
            engine.drain(Duration::from_secs(10))?;
        }
        if action == "start" {
            engine.submit(Envelope::new(Command::Pause(id))?)?;
            assert_eq!(engine.snapshot().tasks[0].durable, pause);
        } else {
            engine.finish(id)?;
        }
    }
    let recovered = engine
        .subscribe(cursor)?
        .last()
        .map(|e| e.after.clone())
        .unwrap_or_else(|| engine.snapshot());
    assert_eq!(recovered, engine.snapshot());
    if action == "resume" {
        assert_eq!(
            engine.inspect_local(id)?.file_name().unwrap(),
            if kind == "tree" {
                "ve-set (1)"
            } else {
                "sample (1).bin"
            }
        );
        let start = Cursor {
            revision: 0,
            ..cursor
        };
        assert_eq!(
            engine
                .subscribe(start)?
                .iter()
                .filter(|e| matches!(e.change, Change::Published(..)))
                .count(),
            1
        );
    }
    assert_eq!(engine.shutdown(Duration::from_secs(10)), Shutdown::Clean);
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{:?}", e.diagnostic());
        std::process::exit(1);
    }
}
