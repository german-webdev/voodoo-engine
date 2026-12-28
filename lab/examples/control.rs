//! PERF-02. Host-driven synthetic transfers. No sockets or wall-clock mocks.
use serde_json::json;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use ve_lab::{MIB, fixture, spec};
use voodoo_engine::*;

fn issue(engine: &mut Engine, command: Command) -> Receipt {
    engine.submit(Envelope::new(command).unwrap()).unwrap()
}

fn us(d: Duration) -> u64 {
    d.as_micros().try_into().unwrap()
}

fn quantile(values: &[u64], p: usize) -> u64 {
    let mut sorted = values.to_owned();
    sorted.sort_unstable();
    sorted[(p * sorted.len()).div_ceil(100) - 1]
}

fn main() {
    let smoke = match std::env::args().nth(1).as_deref() {
        Some("--smoke") => true,
        Some("--full") => false,
        _ => panic!("choose --smoke or --full"),
    };
    let plan: serde_json::Value =
        serde_json::from_str(include_str!("../qualification.json")).unwrap();
    let param = |name: &str| plan["control"][name].as_u64().unwrap();
    let rows = param("rows") as usize;
    let active = param("active") as usize;
    let tick = Duration::from_secs(1) / param("hz") as u32;
    let timeout = Duration::from_secs(param("barrier_timeout_s"));
    let count = if smoke {
        20
    } else {
        param("seconds") as u32 * param("hz") as u32
    };
    let temp = tempfile::tempdir().unwrap();
    let mut engine = Engine::create(
        temp.path(),
        Config {
            writer_slots: active,
            ..Config::default()
        },
    )
    .unwrap();
    issue(
        &mut engine,
        Command::SetLimits(Limits {
            active: active as u8,
            bytes_per_second: None,
        }),
    );
    // Feed eight rotating, rate-limited synthetic sources. None should exhaust
    // the file before the experiment ends, even if it stays active throughout.
    let mut template = spec(256 * MIB);
    template.bytes_per_second = Some(128 * 1024);
    for first in (0..rows).step_by(100) {
        let tasks = (first..rows.min(first + 100))
            .map(|i| TaskSpec {
                root: (i % active) as u8,
                ..template.clone()
            })
            .collect();
        issue(&mut engine, Command::AddBatch(tasks));
    }
    let mut samples = HashMap::<Id, (u64, Instant)>::new();
    let mut receipts = vec![];
    let mut pauses = vec![];
    let mut ages = vec![];
    let mut including_idle = vec![];
    let mut lags = vec![];
    let mut held = None;
    let mut peak = 0;
    let start = Instant::now();
    for i in 0..count {
        let snapshot = engine.snapshot();
        assert_eq!(snapshot.tasks.len(), rows);
        let mut running: Vec<_> = snapshot
            .tasks
            .iter()
            .filter(|t| t.phase == Phase::Transferring)
            .collect();
        assert_eq!(running.len(), active);
        // Oldest published progress first. Supply two independent blocks
        // per command and leave their credits occupied across the call.
        running.sort_by_key(|t| samples.get(&t.id).map(|(_, when)| *when));
        let mut blocks = Vec::new();
        for task in &running[..2] {
            let lease = engine.lease(task.id).unwrap();
            let bytes = fixture(lease.offset, lease.length);
            blocks.push((lease, bytes));
        }
        let command = match held.take() {
            Some(id) => Command::Resume(id),
            None => {
                let id = running[0].id;
                held = Some(id);
                Command::Pause(id)
            }
        };
        let request = Envelope::new(command).unwrap();
        peak = peak.max(engine.credits_used());
        let target = start + tick * i;
        std::thread::sleep(target.saturating_duration_since(Instant::now()));
        for (lease, bytes) in blocks {
            engine.deliver(lease, bytes).unwrap();
        }
        let sent = Instant::now();
        lags.push(us(sent.saturating_duration_since(target)));
        for t in &running {
            if let Some((epoch, sample)) = samples.get(&t.id) {
                let age = us(sent.duration_since(*sample));
                including_idle.push(age);
                if *epoch == t.epoch {
                    ages.push(age);
                }
            }
        }
        let call = Instant::now();
        engine.enqueue(request).unwrap();
        let receipt = engine.dispatch().unwrap().unwrap();
        receipts.push(us(call.elapsed()));
        assert_ne!(receipt.disposition, Disposition::NoChange);
        if held.is_some() {
            let effect = receipt.effect.unwrap();
            assert_eq!(engine.wait_effect(effect, timeout).unwrap(), Outcome::Done);
            pauses.push(us(call.elapsed()));
        }
        engine.drain(timeout).unwrap();
        let after = engine.snapshot();
        let now = Instant::now();
        for t in &running[..2] {
            let next = after.tasks.iter().find(|item| item.id == t.id).unwrap();
            assert!(next.durable > t.durable);
            samples.insert(t.id, (t.epoch, now));
        }
        if (i + 1) % 600 == 0 {
            eprintln!("{} receipts in {} ms", i + 1, start.elapsed().as_millis());
        }
    }
    std::thread::sleep((start + tick * count).saturating_duration_since(Instant::now()));
    let elapsed = start.elapsed();
    assert_eq!(engine.credits_used(), 0);
    assert_eq!(engine.shutdown(timeout), Shutdown::Clean);
    println!(
        "{}",
        json!({
            "smoke":smoke,"rows":rows,"active":active,"elapsed_us":us(elapsed),"receipts":receipts.len(),
            "receipt_p95_us":quantile(&receipts,95),"receipt_p99_us":quantile(&receipts,99),
            "with_idle_p95_us":quantile(&including_idle,95),
            "age_p95_us":quantile(&ages,95),"age_samples":ages.len(),
            "pause_p95_us":quantile(&pauses,95),"pauses":pauses.len(),"timeouts":0,
            "max_command_depth":1,"peak_credits":peak,"credits_left":0,
            "lag_p95_us":quantile(&lags,95),"lag_max_us":lags.iter().max(),
            "late_ticks":lags.iter().filter(|&&lag|lag>=us(tick)).count()
        })
    );
}
