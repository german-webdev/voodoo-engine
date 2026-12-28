//! Blocking HTTP adapter for one idle engine owner. No source URL is persisted.
#[cfg(feature = "lab-metrics")]
#[doc(hidden)]
pub mod metrics;
mod names;
mod parallel;
mod progress;
mod retry;
use crate::store::Store;
use progress::{Progress, Writer};
use retry::Budget;
use ve_http::Span;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Action {
    #[default]
    Resume,
    Retry,
    RestartFromZero,
    Redownload,
}
#[derive(Clone, Copy)]
pub struct Policy {
    pub action: Action,
    pub retries: u8,
    /// Maximum concurrent requests to a single origin. Defaults to one.
    pub connections: u8,
    /// Opt in to slow tail reassignment when unconstrained locally.
    pub adaptive: bool,
    /// Optional per-call trace of completed writes, before sync. No filenames or URLs.
    pub on_write: Option<fn(WriteEvent)>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            action: Action::Resume,
            retries: 4,
            connections: 1,
            adaptive: false,
            on_write: None,
        }
    }
}
#[derive(Clone, Copy, Serialize)]
pub struct WriteEvent {
    pub id: u64,
    pub write_id: u64,
    pub elapsed_us: u64,
    pub start: u64,
    pub end: u64,
}
type Outcome<T> = std::result::Result<T, Failure>;

use crate::{
    platform::{Dir, identity},
    queue::Identity,
    *,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, Write},
    path::Path,
    time::{Duration, Instant},
};
pub use ve_http::{Client, Error as TransportError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    Engine(Error),
    Transport(TransportError),
    Interrupted,
    NeedsSource,
    RestartRequired,
    ResponseBudget,
}
impl From<Error> for Failure {
    fn from(v: Error) -> Self {
        Self::Engine(v)
    }
}
impl From<std::io::Error> for Failure {
    fn from(v: std::io::Error) -> Self {
        Self::Engine(v.into())
    }
}

pub struct Download<'a> {
    pub source: &'a str,
    pub directory: &'a Path,
    pub stem: Option<&'a str>,
    pub expected: Option<[u8; 32]>,
    pub conflict: Conflict,
    pub resume: Option<u64>,
    pub private: bool,
    pub bytes_per_second: Option<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Status {
    pub id: u64,
    pub phase: Phase,
    pub bytes: u64,
    pub name: Option<String>,
    pub verified: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Record {
    pub(crate) view: Status,
    root: Identity,
    key: Id,
    file: Identity,
    expected: Option<[u8; 32]>,
    digest: Option<[u8; 32]>,
    private: bool,
    #[serde(default)]
    progress: Progress,
}
fn verify(file: &mut File, record: &Record) -> Result<()> {
    if identity(file)? != record.file || file.metadata()?.len() != record.view.bytes {
        return Err(Error::Identity);
    }
    file.rewind()?;
    let mut sha = Sha256::new();
    std::io::copy(file, &mut sha)?;
    if Some(sha.finalize().into()) != record.digest
        || record
            .expected
            .is_some_and(|sum| Some(sum) != record.digest)
    {
        return Err(Error::HashMismatch);
    }
    Ok(())
}

impl Engine {
    pub fn http_list(&self) -> Result<Vec<Status>> {
        Ok(self
            .http_store()?
            .http_list()?
            .into_iter()
            .map(|r| r.view)
            .collect())
    }

    pub fn download_http(
        &mut self,
        client: &mut Client,
        request: Download<'_>,
        stop: impl Fn() -> bool,
    ) -> Outcome<Status> {
        self.transfer_http(client, request, Policy::default(), stop)
    }

    /// The source must be supplied again on every call. A restart rotates the
    /// stage identity and never truncates the previous generation.
    pub fn transfer_http(
        &mut self,
        client: &mut Client,
        request: Download<'_>,
        policy: Policy,
        stop: impl Fn() -> bool,
    ) -> Outcome<Status> {
        if request.source.is_empty() {
            return Err(Failure::NeedsSource);
        }
        if !(1..=16).contains(&policy.connections)
            || policy.retries > 4
            || (request.resume.is_none() && policy.action != Action::Resume)
        {
            return Err(Error::InvalidInput.into());
        }
        Client::validate(request.source).map_err(Failure::Transport)?;
        if stop() {
            return Err(Failure::Interrupted);
        }
        let rate = request
            .bytes_per_second
            .into_iter()
            .chain(self.http_rate_cap())
            .min();
        let (store, held) = self.http_admission(policy.action == Action::Redownload)?;
        if request.bytes_per_second == Some(0) {
            return Err(Error::InvalidInput.into());
        }
        if let Some(name) = request.stem {
            validate_name(name)?
        }
        let root = Dir::profile(request.directory)?;
        let root_id = root.id()?;
        if self.http_profile_contains(request.directory)? {
            return Err(Error::UnsafePath.into());
        }
        let list = store.http_list()?;
        let new_id = list.len() as u64 + 1;

        let previous = if let Some(id) = request.resume {
            let r = list
                .into_iter()
                .find(|r| r.view.id == id)
                .ok_or(Error::InvalidInput)?;
            if r.root != root_id || (r.private && !request.private) {
                return Err(Error::Identity.into());
            }
            if policy.action == Action::Redownload {
                if r.view.phase != Phase::Completed {
                    return Err(Error::InvalidTransition.into());
                }
            } else if r.view.phase == Phase::Completed {
                return Err(Error::AlreadyCompleted.into());
            }
            if policy.action == Action::RestartFromZero && r.view.phase == Phase::Publishing {
                return Err(Error::RecoveryConflict.into());
            }
            if !matches!(policy.action, Action::RestartFromZero | Action::Redownload)
                && request.expected.is_some_and(|e| Some(e) != r.expected)
            {
                return Err(Error::Identity.into());
            }
            Some(r)
        } else {
            None
        };
        let mut record = match (previous, policy.action) {
            (Some(r), Action::Resume | Action::Retry) => r,
            (prev, action) => {
                let key = Id::new()?;
                let payload = root.file(&part(key), true, true)?;
                root.sync()?;
                let mut progress = Progress {
                    source: Some(fingerprint(key, request.source)),
                    ..Default::default()
                };
                if action == Action::Redownload && request.stem.is_none() {
                    progress.name = prev.as_ref().and_then(|r| r.view.name.clone());
                }
                let r = Record {
                    view: Status {
                        id: if action == Action::RestartFromZero {
                            request.resume.ok_or(Error::InvalidInput)?
                        } else {
                            new_id
                        },
                        phase: Phase::Paused,
                        bytes: 0,
                        name: None,
                        verified: false,
                    },
                    key,
                    root: root_id,
                    file: identity(&payload)?,
                    expected: request.expected.or_else(|| prev.and_then(|r| r.expected)),
                    digest: None,
                    private: request.private,
                    progress,
                };
                store.http_save(&r)?;
                r
            }
        };
        if held {
            return Ok(record.view);
        }
        if record
            .progress
            .source
            .is_some_and(|v| v != fingerprint(record.key, request.source))
        {
            return Err(Failure::Transport(TransportError::Changed));
        }
        let stage = part(record.key);
        if record.view.phase == Phase::Publishing {
            let name = record.view.name.as_ref().ok_or(Error::RecoveryConflict)?;
            validate_name(name)?;
            match (root.exists(&stage)?, root.exists(name)?) {
                (true, false) => root.publish_part(&stage, name, |f| verify(f, &record))?,
                (false, true) => verify(&mut root.file(name, false, false)?, &record)?,
                _ => return Err(Error::RecoveryConflict.into()),
            }
            root.sync()?;
            record.view.phase = Phase::Completed;
            record.view.verified = record.expected.is_some();
            store.http_save(&record)?;
            return Ok(record.view);
        }
        let mut file = root.file(&stage, false, true)?;
        if identity(&file)? != record.file {
            return Err(Error::Identity.into());
        }

        if record.view.phase == Phase::Blocked || record.progress.source.is_none() {
            return Err(Failure::RestartRequired);
        }
        record.progress.verify(&mut file, record.view.bytes)?;
        let already_sealed = record.progress.sealed;
        if !already_sealed {
            let mut session = Session {
                store,
                request: &request,
                stop: &stop,
                rate,
                start: Instant::now(),
                due: Instant::now(),
                policy,
                writes: 0,
            };
            if let Err(e) = session.receive(client, &mut record, &mut file, policy.retries) {
                if matches!(
                    e,
                    Failure::Transport(
                        TransportError::Changed
                            | TransportError::RangeIgnored
                            | TransportError::Unsatisfied(_)
                            | TransportError::Protocol
                            | TransportError::Limit
                    ) | Failure::RestartRequired
                ) {
                    record.view.phase = Phase::Blocked;
                    store.http_save(&record)?;
                }
                return Err(e);
            }
        }
        if stop() {
            return Err(Failure::Interrupted);
        }
        record.progress.verify(&mut file, record.view.bytes)?;
        if !record.progress.sealed
            || record.progress.first_hole().is_some()
            || file.metadata()?.len() != record.view.bytes
        {
            return Err(Error::RecoveryConflict.into());
        }
        file.rewind()?;
        let mut digest = Sha256::new();
        std::io::copy(&mut file, &mut digest)?;
        let sum: [u8; 32] = digest.finalize().into();
        if record.expected.is_some_and(|x| x != sum) {
            record.view.phase = Phase::Blocked;
            store.http_save(&record)?;
            return Err(Error::HashMismatch.into());
        }
        record.digest = Some(sum);
        drop(file);
        let name = names::choose(
            ve_http::Hints {
                component: String::new(),
                disposition: None,
            },
            if already_sealed {
                request.stem.or(record.progress.name.as_deref())
            } else {
                record.progress.name.as_deref()
            },
            true,
        )?;
        for n in 0..=u8::MAX {
            let candidate = numbered(&name, false, n)?;
            if root.exists(&candidate)? {
                if request.conflict == Conflict::Ask {
                    return Err(Error::ExistingTarget.into());
                }
                continue;
            }
            if stop() {
                return Err(Failure::Interrupted);
            }
            record.view.phase = Phase::Publishing;
            record.view.name = Some(candidate.clone());
            store.http_save(&record)?;
            match root.publish_part(&stage, &candidate, |f| verify(f, &record)) {
                Ok(()) => {
                    root.sync()?;
                    record.view.phase = Phase::Completed;
                    record.view.verified = record.expected.is_some();
                    store.http_save(&record)?;
                    return Ok(record.view);
                }
                Err(Error::ExistingTarget) => {
                    record.view.phase = Phase::Paused;
                    record.view.name = None;
                    store.http_save(&record)?;
                    if request.conflict == Conflict::KeepBoth {
                        continue;
                    }
                    return Err(Error::ExistingTarget.into());
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::ExistingTarget.into())
    }
}
fn part(key: Id) -> String {
    format!(".ve-{}.part", key.hex())
}

fn fingerprint(key: Id, source: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(key.0)
        .chain_update(b"GET identity anonymous v1")
        .chain_update(source)
        .finalize()
        .into()
}
struct Session<'a> {
    store: &'a Store,
    request: &'a Download<'a>,
    stop: &'a dyn Fn() -> bool,
    rate: Option<u64>,
    start: Instant,
    due: Instant,
    policy: Policy,
    writes: u64,
}
impl Session<'_> {
    fn write(
        &mut self,
        writer: &mut Writer,
        r: &mut Record,
        file: &mut File,
        block: &[u8],
        aborted: impl Fn() -> bool,
    ) -> Outcome<()> {
        self.throttle(block.len(), aborted)?;
        let start = writer.cursor;
        writer.push(self.store, r, file, block)?;
        self.writes += 1;
        if let Some(observer) = self.policy.on_write {
            observer(WriteEvent {
                id: r.view.id,
                write_id: self.writes,
                elapsed_us: self.start.elapsed().as_micros() as u64,
                start,
                end: writer.cursor,
            });
        }
        Ok(())
    }

    fn throttle(&mut self, n: usize, aborted: impl Fn() -> bool) -> Outcome<()> {
        if let Some(rate) = self.rate {
            // Share one virtual clock across workers. An idle origin or disk
            // may bank at most one second, regardless of how long it slept.
            let now = Instant::now();
            let oldest = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
            self.due = self.due.max(oldest) + Duration::from_secs_f64(n as f64 / rate as f64);
            while Instant::now() < self.due && !(self.stop)() && !aborted() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        if (self.stop)() || aborted() {
            return Err(Failure::Interrupted);
        }
        Ok(())
    }

    fn receive(
        &mut self,
        client: &mut Client,
        r: &mut Record,
        file: &mut File,
        retries: u8,
    ) -> Outcome<()> {
        let mut budget = Budget {
            store: self.store,
            origin: [0; 32],
            spent: 0,
            limit: retries,
        };
        for _ in 0..16 {
            if (self.stop)() {
                return Err(Failure::Interrupted);
            }
            if self.policy.connections > 1
                && r.view.bytes > 0
                && r.progress.ranged
                && r.progress.validator.is_some()
            {
                return self.parallel(client, r, file, &mut budget);
            }
            let mut start = 0;
            let span = if r.view.bytes > 0 {
                let (lo, hi) = r.progress.first_hole().ok_or(Failure::RestartRequired)?;
                start = lo;
                Some(Span {
                    start,
                    end: hi,
                    total: r.progress.total.ok_or(Failure::RestartRequired)?,
                    tag: r
                        .progress
                        .validator
                        .as_deref()
                        .ok_or(Failure::RestartRequired)?,
                })
            } else {
                None
            };
            let segment = match client.segment(
                self.request.source,
                r.expected.is_some(),
                span,
                self.stop,
                |origin| budget.admit(origin),
            ) {
                Ok(segment) => segment,
                Err(e) => {
                    budget.retry(e, self.stop)?;
                    continue;
                }
            };
            if r.view.bytes == 0 {
                // Only clear uncommitted crash residue after accepting fresh headers.
                file.set_len(0)?;
                r.progress.total = segment.total;
                r.progress.ranged = segment.partial();
                r.progress.validator = segment.validator.clone();
                if r.progress.name.is_none() {
                    r.progress.name = Some(names::choose(
                        segment.hints.clone(),
                        self.request.stem,
                        r.private || self.request.source.contains('?'),
                    )?);
                }
                self.store.http_save(r)?;
            }
            let end = segment.end;
            let mut writer = Writer::new(start);
            let mut local = None;
            // The first GET is the probe as well as a real transfer. Shrink
            // its writable prefix before allocating any additional leases.
            let prefix = 1024 * 1024;
            let expand = self.policy.connections > 1
                && r.progress.ranged
                && r.progress.validator.is_some()
                && start == 0
                && segment.total.is_some_and(|n| n >= 3 * prefix)
                && end.is_some_and(|n| n > prefix);
            let mut narrowed = false;
            let result = segment.copy(self.stop, |block| {
                let block = if expand {
                    &block[..block.len().min((prefix - writer.cursor) as usize)]
                } else {
                    block
                };
                self.write(&mut writer, r, file, block, || false)
                    .map_err(|e| {
                        local = Some(e);
                        TransportError::Sink
                    })?;
                if expand && writer.cursor == prefix {
                    narrowed = true;
                    return Err(TransportError::Canceled);
                }
                Ok(())
            });
            if narrowed {
                writer.commit(self.store, r, file, false)?;
                return self.parallel(client, r, file, &mut budget);
            }
            if result.is_ok() {
                r.progress.total.get_or_insert(writer.cursor);
            }
            if result.is_ok()
                || (end != Some(writer.cursor)
                    && !matches!(
                        result,
                        Err(TransportError::Protocol | TransportError::Limit)
                    ))
            {
                writer.commit(self.store, r, file, result.is_ok())?;
            }
            // A concurrent pause must not hide a protocol violation.
            if let Err(e @ (TransportError::Protocol | TransportError::Limit)) = result {
                return Err(Failure::Transport(e));
            }
            if (self.stop)() {
                return Err(Failure::Interrupted);
            }
            if let Some(e) = local {
                return Err(e);
            }
            if let Err(e) = result {
                budget.retry(e, self.stop)?;
                continue;
            }

            if r.progress.sealed {
                return Ok(());
            }
        }
        Err(Failure::ResponseBudget)
    }
}
#[test]
fn http09_recover_intent_locally_and_reject_same_identity_mutation() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("profile");
    let profile = || Engine::http_open(&path, Config::default()).unwrap();
    let root = Dir::profile(work.path()).unwrap();
    let key = Id::new().unwrap();
    let stage = part(key);
    let name = "finished.bin";
    let mut file = root.file(&stage, true, true).unwrap();
    file.write_all(b"good").unwrap();
    file.sync_all().unwrap();
    let sum = Sha256::digest(b"good").into();
    let record = Record {
        view: Status {
            id: 1,
            phase: Phase::Publishing,
            bytes: 4,
            name: Some(name.into()),
            verified: false,
        },
        root: root.id().unwrap(),
        key,
        file: identity(&file).unwrap(),
        expected: Some(sum),
        digest: Some(sum),
        private: false,
        progress: Progress::default(),
    };
    let engine = profile();
    engine.http_list().unwrap();
    engine.http_store().unwrap().http_save(&record).unwrap();
    drop(engine);
    let resume = || {
        profile().download_http(
            &mut Client::loopback(1).unwrap(),
            Download {
                source: "https://a.test/file",
                directory: work.path(),
                stem: None,
                expected: None,
                conflict: Conflict::KeepBoth,
                resume: Some(1),
                private: false,
                bytes_per_second: None,
            },
            || false,
        )
    };
    file.rewind().unwrap();
    file.write_all(b"evil").unwrap();
    drop(file);
    assert_eq!(resume().unwrap_err(), Failure::Engine(Error::HashMismatch));
    assert!(!root.exists(name).unwrap());
    assert!(!profile().http_list().unwrap()[0].verified);
    root.file(&stage, false, true)
        .unwrap()
        .write_all(b"good")
        .unwrap();
    let p = work.path().join(name);
    std::fs::write(&p, b"keep").unwrap();
    assert_eq!(
        resume().unwrap_err(),
        Failure::Engine(Error::RecoveryConflict)
    );
    assert_eq!(std::fs::read(&p).unwrap(), b"keep");
    std::fs::remove_file(&p).unwrap();
    let published = resume().unwrap();
    assert!(published.verified);
    assert_eq!(std::fs::read(&p).unwrap(), b"good");
    assert_eq!(profile().http_list().unwrap()[0].name, published.name);
}

#[test]
fn api08_held_redownload_allocates_distinct_paused_work_without_network() {
    let work = tempfile::tempdir().unwrap();
    let mut engine = Engine::http_open(&work.path().join("profile"), Config::default()).unwrap();
    let root = Dir::profile(work.path()).unwrap();
    let key = Id::new().unwrap();
    let file = root.file("done", true, true).unwrap();
    let store = engine.http_store().unwrap();
    store.http_list().unwrap();
    store
        .http_save(&Record {
            view: Status {
                id: 1,
                phase: Phase::Completed,
                bytes: 0,
                name: Some("done".into()),
                verified: false,
            },
            root: root.id().unwrap(),
            file: identity(&file).unwrap(),
            key,
            expected: None,
            digest: Some(Sha256::digest([]).into()),
            private: true,
            progress: Progress::default(),
        })
        .unwrap();
    engine
        .submit(Envelope::new(Command::PauseAll).unwrap())
        .unwrap();
    let mut repeat = |source| {
        engine.transfer_http(
            &mut Client::loopback(1).unwrap(),
            Download {
                source,
                directory: work.path(),
                stem: None,
                expected: None,
                conflict: Conflict::KeepBoth,
                resume: Some(1),
                private: true,
                bytes_per_second: None,
            },
            Policy {
                action: Action::Redownload,
                ..Default::default()
            },
            || false,
        )
    };
    assert_eq!(repeat("").unwrap_err(), Failure::NeedsSource);
    let status = repeat("https://a.test/done").unwrap();
    assert_eq!((status.id, status.phase), (2, Phase::Paused));
    assert_eq!(engine.http_list().unwrap()[1].phase, Phase::Paused);
    engine
        .submit(Envelope::new(Command::ResumeAll).unwrap())
        .unwrap();
    assert_eq!(engine.http_list().unwrap()[0].phase, Phase::Completed);
}
#[test]
fn http06_transient_budget_is_shared_and_never_extends_on_permanent_errors() {
    let temp = tempfile::tempdir().unwrap();
    let engine = Engine::http_open(&temp.path().join("profile"), Config::default()).unwrap();
    let store = engine.http_store().unwrap();
    for (i, error) in [
        TransportError::Connection,
        TransportError::Timeout,
        TransportError::Dns,
    ]
    .into_iter()
    .enumerate()
    {
        let mut budget = Budget {
            store,
            origin: [i as u8; 32],
            spent: 1,
            limit: 1,
        };
        assert_eq!(
            budget.retry(error, &|| false),
            Err(Failure::Transport(error))
        );
        assert!(store.http_until(budget.origin, None).unwrap() > 0);
        assert_eq!(budget.spent, 1);
    }
}
