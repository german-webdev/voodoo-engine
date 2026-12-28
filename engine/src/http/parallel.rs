//! Scoped network workers never receive a file or a database handle.
//! Each may submit one 64 KiB block, then it must wait for a disk credit.
use super::*;
use std::ops::Range;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc::{self, RecvTimeoutError, SyncSender},
};
const MIB: u64 = 1024 * 1024;
const ALIGN: u64 = MIB / 4;

fn plan(mut gaps: Vec<Range<u64>>, slots: usize) -> Vec<Range<u64>> {
    gaps.sort_by_key(|r| std::cmp::Reverse(r.end - r.start));
    let mut result = Vec::new();
    for mut gap in gaps {
        let width = (gap.end - gap.start).div_ceil(slots as u64).div_ceil(ALIGN) * ALIGN;
        while gap.start < gap.end {
            let end = (gap.start + width.clamp(MIB, 8 * MIB)).min(gap.end);
            result.push(gap.start..end);
            if result.len() == slots {
                return result;
            }
            gap.start = end;
        }
    }
    result
}

struct Lease {
    bounds: Range<u64>,
    active: bool,
    wire_end: Option<u64>,
    writer: Writer,
}
impl Lease {
    fn new(bounds: Range<u64>) -> Self {
        Self {
            writer: Writer::new(bounds.start),
            bounds,
            active: true,
            wire_end: None,
        }
    }
    fn accepts(&self, offset: u64, len: usize) -> bool {
        self.active
            && offset == self.writer.cursor
            && len != 0
            && len <= 65536
            && offset
                .checked_add(len as u64)
                .is_some_and(|end| end <= self.bounds.end)
    }
}

struct Block {
    owner: usize,
    offset: u64,
    wire_end: u64,
    data: Vec<u8>,
    credit: SyncSender<()>,
}
#[derive(Default)]
struct Wave {
    cancel: std::sync::Arc<AtomicBool>,
    pressured: AtomicBool,
    pressure: std::sync::Mutex<Option<Instant>>,
    fastest: AtomicU64,
    adaptive: bool,
}
impl Wave {
    fn stopped(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }
    fn split(&self, received: u64, left: u64, reading: Duration) -> bool {
        if !self.adaptive
            || self.pressured.load(Ordering::Relaxed)
            || self.pressure.lock().map_or(true, |last| {
                last.is_some_and(|t| t.elapsed() < Duration::from_secs(2))
            })
            || left < 2 * MIB
            || reading < Duration::from_secs(2)
            || self.stopped()
        {
            return false;
        }
        // Only a peer with a fully framed response can free a slot. Exclude
        // time waiting for the writer from both estimates.
        let peer = self.fastest.load(Ordering::Relaxed) as f64;
        let rate = received as f64 / reading.as_secs_f64();
        if peer <= rate * 2. || rate <= 0. {
            return false;
        }
        let alone = left as f64 / rate;
        let split = alone / 2.0 + 0.5;
        alone - split > 0.5 && split < alone * 0.8
    }

    fn submit(
        &self,
        tx: &SyncSender<Block>,
        owner: usize,
        offset: u64,
        wire_end: u64,
        data: &[u8],
    ) -> ve_http::Result<()> {
        let wait = Instant::now();
        let (credit, rx) = mpsc::sync_channel(1);
        #[cfg(feature = "lab-metrics")]
        let _pending = metrics::Pending::acquire(data.len());
        tx.send(Block {
            owner,
            offset,
            wire_end,
            data: data.to_vec(),
            credit,
        })
        .map_err(|_| TransportError::Canceled)?;
        rx.recv().map_err(|_| TransportError::Canceled)?;
        if wait.elapsed() > Duration::from_millis(100) {
            *self.pressure.lock().map_err(|_| TransportError::Sink)? = Some(Instant::now());
        }

        Ok(())
    }
    fn fetch(
        &self,
        mut client: Client,
        source: &str,
        span: Span<'_>,
        owner: usize,
        tx: SyncSender<Block>,
    ) -> ve_http::Result<Finish> {
        let stop = || self.stopped();
        // Continuations cannot redirect. The owner admitted this origin for
        // the entire wave before allocating workers.
        let response = client.segment(source, false, Some(span), &stop, |_| Ok(()))?;
        let wire_end = response.end.ok_or(TransportError::Protocol)?;
        let mut offset = span.start;
        let mut reading = Duration::ZERO;
        let mut since = Instant::now();
        let mut cut = false;
        let result = response.copy(&stop, |data| {
            reading += since.elapsed();
            self.submit(&tx, owner, offset, wire_end, data)?;
            offset += data.len() as u64;
            if self.split(offset - span.start, wire_end - offset, reading) {
                cut = true;
                return Err(TransportError::Canceled);
            }
            since = Instant::now();
            Ok(())
        });
        if cut {
            return Ok(Finish::Split);
        }
        result?;
        if offset != wire_end {
            return Err(TransportError::Protocol);
        }
        let speed = ((offset - span.start) as f64 / reading.as_secs_f64().max(0.001)) as u64;
        self.fastest.fetch_max(speed, Ordering::Relaxed);
        Ok(if wire_end == span.end {
            Finish::Full
        } else {
            Finish::Short
        })
    }
}
#[derive(Clone, Copy)]
enum Finish {
    Full,
    Short,
    Split,
}

fn invalidates(e: TransportError) -> bool {
    use TransportError::*;
    matches!(
        e,
        Changed | RangeIgnored | Unsatisfied(_) | Protocol | Limit
    )
}

impl Session<'_> {
    fn drain(
        &mut self,
        wave: &Wave,
        leases: &mut [Lease],
        rx: mpsc::Receiver<Block>,
        r: &mut Record,
        file: &mut File,
    ) -> Outcome<()> {
        loop {
            if (self.stop)() {
                return Err(Failure::Interrupted);
            }
            let block = match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(block) => block,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            };
            let lease = leases.get_mut(block.owner).ok_or(Error::RecoveryConflict)?;
            if !lease.accepts(block.offset, block.data.len())
                || block.wire_end > lease.bounds.end
                || block.offset + block.data.len() as u64 > block.wire_end
                || *lease.wire_end.get_or_insert(block.wire_end) != block.wire_end
            {
                return Err(Error::RecoveryConflict.into());
            }
            self.write(&mut lease.writer, r, file, &block.data, || wave.stopped())?;
            if (self.stop)() || wave.stopped() {
                return Err(Failure::Interrupted);
            }
            block.credit.send(()).map_err(|_| Error::Internal)?;
        }
    }

    /// The channel, workers and lease IDs are scoped to one wave. All senders
    /// close and all threads join before the map can issue another lease.
    pub(super) fn parallel(
        &mut self,
        client: &Client,
        r: &mut Record,
        file: &mut File,
        budget: &mut Budget<'_>,
    ) -> Outcome<()> {
        let source = self.request.source;
        let origin = Client::origin(source).map_err(Failure::Transport)?;
        let total = r.progress.total.ok_or(Failure::RestartRequired)?;
        let tag = r
            .progress
            .validator
            .clone()
            .ok_or(Failure::RestartRequired)?;
        let mut shorts = 0;
        let mut slots = usize::from(self.policy.connections);
        let mut changes = 0;
        while !r.progress.sealed {
            if (self.stop)() {
                return Err(Failure::Interrupted);
            }
            budget.admit(&origin).map_err(Failure::Transport)?;
            let mut leases: Vec<_> = plan(r.progress.holes(), slots)
                .into_iter()
                .map(Lease::new)
                .collect();
            if leases.is_empty() {
                return Err(Error::RecoveryConflict.into());
            }
            let wave = Wave {
                adaptive: self.policy.adaptive && self.rate.is_none() && slots > 1 && changes < 4,
                ..Default::default()
            };
            let factory = client.worker_factory(wave.cancel.clone());
            let (tx, rx) = mpsc::sync_channel(leases.len());
            let (local, results) = std::thread::scope(|scope| {
                let mut handles = Vec::new();
                let mut failed = false;
                for (id, lease) in leases.iter().enumerate() {
                    let tx = tx.clone();
                    let wave = &wave;
                    let factory = &factory;
                    let span = Span {
                        start: lease.bounds.start,
                        end: lease.bounds.end,
                        total,
                        tag: &tag,
                    };
                    match std::thread::Builder::new().spawn_scoped(scope, move || {
                        let result = wave.fetch(factory(), source, span, id, tx);
                        if result.is_err_and(invalidates) {
                            wave.cancel.store(true, Ordering::Release);
                        }
                        if result.is_err() {
                            wave.pressured.store(true, Ordering::Relaxed);
                        }
                        result
                    }) {
                        Ok(h) => handles.push(h),
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
                drop(tx);
                let local = if failed {
                    drop(rx);
                    Err(Error::Internal.into())
                } else {
                    self.drain(&wave, &mut leases, rx, r, file)
                };
                wave.cancel.store(true, Ordering::Release);
                let results: Vec<_> = handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or(Err(TransportError::Sink)))
                    .collect();
                (local, results)
            });
            let mut transient = None;
            let mut terminal = None;
            let mut deadline = None;
            for (lease, result) in leases.iter_mut().zip(results) {
                lease.active = false;
                match result {
                    Ok(Finish::Short) => shorts += 1,
                    Ok(Finish::Split) => changes += 1,
                    Ok(Finish::Full) => {}
                    Err(e) => {
                        use TransportError::*;
                        match e {
                            Temporary(t) => {
                                deadline = deadline.max(t);
                                transient = Some(e);
                                slots = 1;
                            }
                            Connection | Dns | Timeout | Truncated => {
                                transient = Some(e);
                            }
                            Canceled
                                if (self.stop)()
                                    || local.is_err()
                                    || terminal.is_some_and(invalidates) => {}
                            _ => {
                                if !terminal.is_some_and(invalidates) {
                                    terminal = Some(e);
                                }
                            }
                        }
                    }
                }
                let complete = result.is_ok();
                if complete
                    || (lease.wire_end.is_some_and(|end| lease.writer.cursor < end)
                        && !matches!(
                            result,
                            Err(TransportError::Protocol | TransportError::Limit)
                        ))
                {
                    lease.writer.commit(self.store, r, file, complete)?;
                }
            }
            if let Some(t) = deadline {
                self.store.http_until(budget.origin, Some(t))?;
            }
            if let Some(e) = terminal {
                return Err(Failure::Transport(e));
            }
            local?;
            if (self.stop)() {
                return Err(Failure::Interrupted);
            }
            if let Some(e) = transient {
                budget.retry(e, self.stop)?;
            }
            if shorts >= 16 && !r.progress.sealed {
                return Err(Failure::ResponseBudget);
            }
        }
        Ok(())
    }
}

#[test]
fn http05_exhaustive_small_files_with_reordered_and_retired_owners() {
    let mut seed = 0x8ac0_7612_u64;
    let mut next = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        seed >> 32
    };
    for _ in 0..1000 {
        let n = 1 + (next() % 240) as usize;
        let mut bitmap = vec![false; n];
        let mut gaps = vec![];
        let mut start = 0;
        while start < n {
            let end = (start + 1 + (next() % 19) as usize).min(n);
            gaps.push(start as u64..end as u64);
            start = end;
        }
        let mut retired = Vec::new();
        while !gaps.is_empty() {
            let mut scheduled = plan(gaps.clone(), 1 + next() as usize % 16);
            while !scheduled.is_empty() {
                let index = next() as usize % scheduled.len();
                let bounds = scheduled.swap_remove(index);
                let mut owner = Lease::new(bounds.clone());
                let start = bounds.start;
                let len = 1 + next() % (bounds.end - start);
                assert!(owner.accepts(start, len as usize));
                assert!(!owner.accepts(start, 0));
                assert!(!owner.accepts(start, (bounds.end - start + 1) as usize));
                for marked in &mut bitmap[start as usize..(start + len) as usize] {
                    assert!(!*marked);
                    *marked = true;
                }
                owner.writer.cursor += len;
                assert!(!owner.accepts(start, len as usize));
                gaps.retain(|g| g != &bounds);
                if start + len < bounds.end {
                    gaps.push(start + len..bounds.end);
                }
                owner.active = false;
                retired.push(owner);
            }
        }
        assert!(bitmap.into_iter().all(|b| b));
        for lease in retired {
            assert!(!lease.accepts(lease.writer.cursor, 1));
        }
    }
}

#[test]
fn http07_tail_requires_remote_slowdown_and_spare_capacity() {
    let wave = Wave {
        adaptive: true,
        ..Default::default()
    };
    let eligible = || wave.split(MIB, 6 * MIB, Duration::from_secs(3));
    assert!(!eligible());
    wave.fastest.store(4 * MIB, Ordering::Relaxed);
    assert!(!wave.split(MIB, 6 * MIB, Duration::from_secs(1)));
    assert!(eligible());
    // Hold a real disk credit and require a clean observation period afterwards.
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::scope(|scope| {
        let job = scope.spawn(|| wave.submit(&tx, 0, 0, 1, b"x"));
        let block = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        assert!(!job.is_finished());
        block.credit.send(()).unwrap();
        job.join().unwrap().unwrap();
    });
    assert!(!eligible());
    let limited = Wave {
        adaptive: false,
        fastest: AtomicU64::new(4 * MIB),
        ..Default::default()
    };
    assert!(!limited.split(MIB, 6 * MIB, Duration::from_secs(3)));
}

#[test]
fn http05_large_gaps_split_and_reassign_only_unwritten_suffixes() {
    for i in 1..=1000u64 {
        let n = (3 + i % 78) * MIB + i * 123;
        let slots = 2 + i as usize % 15;
        let start = i * 7;
        let mut gaps = std::iter::once(start..n).collect::<Vec<_>>();
        let mut complete = Vec::new();
        let initial = plan(gaps.clone(), slots);
        assert!(initial.len() > 1);
        for (index, part) in initial.into_iter().rev().enumerate() {
            let mut lease = Lease::new(part.clone());
            let cut = if index % 2 == 0 {
                part.start + (part.end - part.start) / 2
            } else {
                part.end
            };
            while lease.writer.cursor < cut {
                let len = (cut - lease.writer.cursor).min(65536);
                assert!(lease.accepts(lease.writer.cursor, len as usize));
                lease.writer.cursor += len;
            }
            lease.active = false;
            assert!(!lease.accepts(cut, 1));
            let pos = gaps
                .iter()
                .position(|g| g.start <= part.start && cut <= g.end)
                .unwrap();
            let gap = gaps.swap_remove(pos);
            if gap.start < part.start {
                gaps.push(gap.start..part.start);
            }
            if cut < gap.end {
                gaps.push(cut..gap.end);
            }
            complete.push(part.start..cut);
        }
        let mut cover = complete;
        for g in gaps {
            let mut at = g.start;
            while at < g.end {
                let next = plan(std::iter::once(at..g.end).collect(), slots);
                at = next.last().unwrap().end;
                cover.extend(next);
            }
        }
        cover.sort_by_key(|r| r.start);
        assert_eq!(cover[0].start, start);
        assert!(cover.windows(2).all(|pair| pair[0].end == pair[1].start));
        assert_eq!(cover.last().unwrap().end, n);
    }
}

#[test]
fn api05_cancel_while_writer_holds_the_credit() {
    use std::sync::{Barrier, LazyLock};
    static GATE: LazyLock<Barrier> = LazyLock::new(|| Barrier::new(2));
    fn hold(_: WriteEvent) {
        GATE.wait();
        GATE.wait();
    }
    let work = tempfile::tempdir().unwrap();
    let engine = Engine::http_open(&work.path().join("profile"), Config::default()).unwrap();
    let root = Dir::profile(work.path()).unwrap();
    let key = Id::new().unwrap();
    let mut file = root.file(&part(key), true, true).unwrap();
    let mut r = Record {
        view: Status {
            id: 1,
            phase: Phase::Paused,
            bytes: 0,
            name: None,
            verified: false,
        },
        root: root.id().unwrap(),
        file: identity(&file).unwrap(),
        key,
        expected: None,
        digest: None,
        private: false,
        progress: Progress {
            total: Some(4 * MIB),
            ..Default::default()
        },
    };
    let request = Download {
        source: "https://a.test/file",
        directory: work.path(),
        stem: None,
        expected: None,
        conflict: Conflict::KeepBoth,
        resume: None,
        private: false,
        bytes_per_second: None,
    };
    let stopped = AtomicBool::new(false);
    let mut session = Session {
        store: engine.http_store().unwrap(),
        request: &request,
        stop: &|| stopped.load(Ordering::Acquire),
        rate: None,
        start: Instant::now(),
        due: Instant::now(),
        policy: Policy {
            on_write: Some(hold),
            ..Default::default()
        },
        writes: 0,
    };
    let mut leases: Vec<_> = plan(std::iter::once(0..4 * MIB).collect(), 2)
        .into_iter()
        .map(Lease::new)
        .collect();
    let (tx, rx) = mpsc::sync_channel(2);
    let mut credits = vec![];
    for (owner, l) in leases.iter().enumerate() {
        let (credit, back) = mpsc::sync_channel(1);
        credits.push(back);
        tx.send(Block {
            owner,
            offset: l.bounds.start,
            wire_end: l.bounds.end,
            data: vec![7; 4096],
            credit,
        })
        .unwrap();
    }
    drop(tx);
    let wave = Wave::default();
    std::thread::scope(|scope| {
        let stopped_ref = &stopped;
        scope.spawn(move || {
            GATE.wait();
            let held = credits
                .iter()
                .all(|rx| matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
            stopped_ref.store(true, Ordering::Release);
            GATE.wait();
            assert!(held);
            for credit in credits {
                assert!(matches!(
                    credit.recv_timeout(Duration::from_secs(3)),
                    Err(RecvTimeoutError::Disconnected)
                ));
            }
        });
        assert_eq!(
            session.drain(&wave, &mut leases, rx, &mut r, &mut file),
            Err(Failure::Interrupted)
        );
    });
    assert_eq!(session.writes, 1);
    assert_eq!(file.metadata().unwrap().len(), 4096);
    assert_eq!(r.view.bytes, 0);
}
