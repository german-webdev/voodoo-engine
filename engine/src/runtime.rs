use crate::{
    platform::Dir,
    queue::{Extent, Pending, State},
    store::Store,
    *,
};
use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    path::{Path, PathBuf},
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub struct Config {
    pub observer: Arc<dyn Observer>,
    pub clock: Arc<dyn Clock>,
    pub writer_slots: usize,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            observer: Arc::new(()),
            clock: Arc::new(Instant::now()),
            writer_slots: 2,
        }
    }
}

struct Bucket {
    rate: Option<u64>,
    tokens: u128,
    last: u64,
}
impl Bucket {
    fn new(rate: Option<u64>, now: u64) -> Self {
        Self {
            rate,
            tokens: rate.unwrap_or(0) as u128 * 1000,
            last: now,
        }
    }
    fn available(&mut self, rate: Option<u64>, now: u64) -> u64 {
        if self.rate != rate {
            *self = Self::new(rate, now);
        }
        let Some(r) = rate else { return u64::MAX };
        self.tokens = (self
            .tokens
            .saturating_add(now.saturating_sub(self.last) as u128 * r as u128))
        .min(r as u128 * 1000);
        self.last = self.last.max(now);
        (self.tokens / 1000) as u64
    }
    fn spend(&mut self, n: u64) {
        if self.rate.is_some() {
            self.tokens -= n as u128 * 1000;
        }
    }
}

/// A single mutable owner serializes decisions. Disk writers only return extents.
/// Dropping the owner joins them before releasing the profile lock.
pub struct Engine {
    state: State,
    store: Option<Store>,
    lock: Option<File>,
    profile: Arc<Dir>,
    path: PathBuf,
    config: Config,
    closing: bool,
    poisoned: bool,
    failed_drain: bool,
    reads: HashMap<Id, Lease>,
    writes: HashMap<Id, JoinHandle<Result<Extent>>>,
    secrets: HashMap<Id, Zeroizing<Vec<u8>>>,
    deletion: Option<(DeletePreview, u64)>,
    global: Bucket,
    buckets: HashMap<Id, Bucket>,
    normal: VecDeque<Envelope>,
    urgent: VecDeque<Envelope>,
}
impl Drop for Engine {
    fn drop(&mut self) {
        for (_, handle) in self.writes.drain() {
            let _ = handle.join();
        }
    }
}
impl Engine {
    /// Initialize an existing, empty, trusted private directory.
    pub fn create(path: &Path, config: Config) -> Result<Self> {
        Self::start(path, config, true)
    }
    /// Open an existing profile. Never initialize on open failure.
    pub fn open(path: &Path, config: Config) -> Result<Self> {
        Self::start(path, config, false)
    }
    fn start(path: &Path, config: Config, new: bool) -> Result<Self> {
        if !(1..=8).contains(&config.writer_slots) {
            return Err(Error::InvalidInput);
        }
        let profile = Arc::new(Dir::profile(path)?);
        if new && std::fs::read_dir(&profile.path)?.next().is_some() {
            return Err(Error::ExistingTarget);
        }
        let lock = profile.file("owner", new, true).map_err(|e| {
            if e == Error::SharingViolation {
                Error::ProfileLocked
            } else {
                e
            }
        })?;
        lock.try_lock().map_err(|_| Error::ProfileLocked)?;
        let mut roots = Vec::new();
        if new {
            for i in 0..8 {
                roots.push(profile.child(&format!("out-{i}"), true)?.id()?);
            }
        }
        for name in [
            "queue.db",
            "queue.db-shm",
            "queue.db-wal",
            "queue.db-journal",
        ] {
            if profile.exists(name)? {
                profile.file(name, false, false)?;
            }
        }
        let (store, state) = Store::open(&path.join("queue.db"), new, roots)?;
        profile.sync()?;
        let global = Bucket::new(state.limits.bytes_per_second, config.clock.millis());
        let mut engine = Self {
            state,
            store: Some(store),
            lock: Some(lock),
            path: path.to_owned(),
            profile,
            config,
            global,
            deletion: None,
            reads: HashMap::new(),
            writes: HashMap::new(),
            secrets: HashMap::new(),
            buckets: HashMap::new(),
            normal: VecDeque::new(),
            urgent: VecDeque::new(),
            closing: false,
            poisoned: false,
            failed_drain: false,
        };
        if !new {
            engine.recover()?;
        }
        Ok(engine)
    }
    fn recover(&mut self) -> Result<()> {
        self.config.observer.at(Point::Recovery)?;
        let mut s = self.state.clone();
        let mut published = Vec::new();
        s.tasks.retain(|t| !t.removed());
        for t in &mut s.tasks {
            t.finish_stop();
            t.stop_for_recovery();
            // A missing root makes the visible count zero. Preserve the old
            // extent map as a candidate and revalidate it on every reopen.
            if t.view.phase == Phase::Blocked && t.view.durable == 0 {
                t.view.durable = t.extents.last().map_or(0, |x| x.end);
            }
            match disk::recover(&self.profile, t) {
                Ok(Some(p)) => {
                    // A directory sync can fail after several independent renames.
                    // Keep the remaining intents recoverable between event commits.
                    t.view.phase = Phase::Publishing;
                    t.view.error = None;
                    published.push((t.id(), p));
                }
                Ok(None) => {
                    if t.intent.take().is_some() {
                        // Only the verified stage exists. A new attempt must
                        // reserve a name again, following an explicit resume.
                        t.view.phase = Phase::Paused;
                        t.view.recovery = true;
                        t.view.error = None;
                    }
                    if t.view.result.is_some() {
                        t.view.phase = Phase::Completed;
                        t.view.error = None;
                    }
                    if t.spec.secret.is_some()
                        && t.view.phase != Phase::Canceled
                        && t.view.result.is_none()
                        && matches!(
                            t.view.error,
                            None | Some(
                                Error::SecretRequired
                                    | Error::Storage
                                    | Error::SharingViolation
                                    | Error::DiskFull
                                    | Error::Timeout
                                    | Error::Remote
                            )
                        )
                    {
                        t.fail(Error::SecretRequired);
                    }
                }
                Err(e) => {
                    t.view.durable = 0;
                    t.fail(e);
                }
            }
        }
        s.schedule()?;
        if published.is_empty() && s != self.state {
            return self.save(s, Change::Recovered, None);
        }
        for (id, p) in published {
            Self::complete(s.edit(id)?, p);
            self.save(s, Change::Published(id, p), None)?;
            s = self.state.clone();
        }
        Ok(())
    }
    fn db(&self) -> Result<&Store> {
        self.store.as_ref().ok_or(Error::InvalidTransition)
    }
    fn ready(&self) -> Result<()> {
        if self.poisoned || self.failed_drain {
            return Err(Error::DrainFailed);
        }
        if self.closing {
            return Err(Error::InvalidTransition);
        }
        Ok(())
    }
    fn save(
        &mut self,
        mut s: State,
        change: Change,
        cmd: Option<(&Envelope, &Receipt)>,
    ) -> Result<()> {
        if self.poisoned {
            return Err(Error::DrainFailed);
        }
        let finished = s.bump(&self.state)?;
        let event = Event {
            change,
            after: s.snapshot(),
            finished,
        };
        if let Err(e) = self.store.as_mut().ok_or(Error::InvalidTransition)?.commit(
            &s,
            &event,
            cmd,
            &*self.config.observer,
        ) {
            self.poisoned = true;
            return Err(e);
        }
        self.state = s;
        self.reads.retain(|id, l| {
            self.state
                .get(*id)
                .is_ok_and(|t| t.view.phase == Phase::Transferring && t.view.epoch == l.epoch)
        });
        self.buckets.retain(|id, _| self.state.get(*id).is_ok());
        Ok(())
    }
    pub fn snapshot(&self) -> Snapshot {
        self.state.snapshot()
    }
    pub fn subscribe(&self, after: Cursor) -> Result<Vec<Event>> {
        self.db()?.since(after, self.snapshot().cursor)
    }
    /// Trusted local view only. Serialized events carry an opaque publication ID.
    pub fn inspect_local(&self, id: Id) -> Result<PathBuf> {
        let t = self.state.get(id)?;
        let p = t.view.result.ok_or(Error::InvalidTransition)?;
        if t.view.phase != Phase::Completed {
            return Err(Error::InvalidTransition);
        }
        Ok(self
            .path
            .join(disk::root_name(t))
            .join(t.spec.layout.name(p.copy)?))
    }
    /// One-use confirmation, valid for 30 seconds and this revision only.
    /// No path-based unlink fallback on platforms lacking a handle operation.
    pub fn preview_delete(&mut self, id: Id) -> Result<DeletePreview> {
        self.ready()?;
        let t = self.state.get(id)?;
        if !cfg!(windows) || t.view.phase != Phase::Completed || t.spec.layout == Layout::TreeV1 {
            return Err(Error::Denied);
        }
        disk::recover(&self.profile, t)?;
        let a = t.artifact.as_ref().ok_or(Error::Identity)?;
        if self.state.tasks.iter().any(|other| {
            other.id() != id
                && other
                    .artifact
                    .as_ref()
                    .is_some_and(|b| b.files.contains(&a.payload))
        }) {
            return Err(Error::Denied);
        }
        let preview = DeletePreview {
            task: id,
            token: Id::new()?,
            revision: self.state.revision,
            bytes: t.spec.length,
            publication: t.view.result.ok_or(Error::Internal)?,
        };
        self.deletion = Some((preview, self.config.clock.millis()));
        Ok(preview)
    }
    pub fn confirm_delete(&mut self, token: Id) -> Result<()> {
        self.ready()?;
        let (p, time) = self.deletion.take().ok_or(Error::Denied)?;
        if p.token != token || self.config.clock.millis().saturating_sub(time) >= 30_000 {
            return Err(Error::Denied);
        }
        if p.revision != self.state.revision {
            return Err(Error::StaleRevision);
        }
        #[cfg(not(windows))]
        {
            Err(Error::Denied)
        }
        #[cfg(windows)]
        {
            let id = p.task;
            self.save(self.state.clone(), Change::DeletePrepared(id), None)?;
            disk::delete_result(&self.profile, self.state.get(id)?)?;
            let mut s = self.state.clone();
            s.tasks.remove(s.index(id)?);
            self.save(s, Change::Deleted(id), None)
        }
    }
    pub fn prepare_input(&mut self, input: Vec<u8>) -> Result<Id> {
        let secret = Zeroizing::new(input);
        self.ready()?;
        if secret.is_empty() || secret.len() > 65536 || self.secrets.len() >= 256 {
            return Err(Error::InvalidInput);
        }
        let id = Id::new()?;
        self.secrets.insert(id, secret);
        Ok(id)
    }
    pub fn enqueue(&mut self, e: Envelope) -> Result<()> {
        self.ready()?;
        if matches!(&e.command, Command::AddBatch(v) if v.len()>100) {
            return Err(Error::InvalidInput);
        }
        let urgent = matches!(
            e.command,
            Command::Pause(_) | Command::Cancel(_) | Command::RemoveRecord(_) | Command::PauseAll
        );
        let (q, max) = if urgent {
            (&mut self.urgent, STOPS)
        } else {
            (&mut self.normal, COMMANDS)
        };
        if q.len() >= max {
            return Err(Error::Busy);
        }
        q.push_back(e);
        Ok(())
    }
    pub fn dispatch(&mut self) -> Option<Result<Receipt>> {
        let e = self
            .urgent
            .pop_front()
            .or_else(|| self.normal.pop_front())?;
        Some(self.submit(e))
    }
    pub fn submit(&mut self, e: Envelope) -> Result<Receipt> {
        self.ready()?;
        if e.major != API_MAJOR {
            return Err(Error::UnsupportedVersion);
        }
        if let Some(receipt) = self.db()?.receipt(&e)? {
            return Ok(receipt);
        }
        let mut s = self.state.clone();
        let ids = s.apply(
            &e,
            &self.writes.keys().copied().collect(),
            &self.secrets.keys().copied().collect(),
        )?;
        let stops: Vec<_> = s
            .tasks
            .iter()
            .filter(|t| {
                t.view.phase == Phase::Stopping
                    && (ids.contains(&t.id())
                        || matches!(
                            e.command,
                            Command::PauseAll | Command::ResumeAll | Command::SetLimits(_)
                        ))
            })
            .map(|t| t.id())
            .collect();
        let (disposition, effect) = if !stops.is_empty() {
            let effect = Id::new()?;
            s.pending.push(Pending {
                effect,
                tasks: stops,
            });
            (Disposition::Pending, Some(effect))
        } else if s == self.state {
            (Disposition::NoChange, None)
        } else {
            (Disposition::Applied, None)
        };
        let receipt = Receipt {
            request: e.request,
            revision: s.revision.checked_add(1).ok_or(Error::Internal)?,
            tasks: ids,
            disposition,
            effect,
        };
        self.config.observer.at(Point::BeforeReceipt)?;
        self.save(s, Change::Command(e.request), Some((&e, &receipt)))?;
        self.config.observer.at(Point::AfterCommit)?;
        Ok(receipt)
    }
    pub fn wait_effect(&mut self, id: Id, timeout: Duration) -> Result<Outcome> {
        let start = Instant::now();
        loop {
            self.poll()?;
            if !self.state.pending.iter().any(|p| p.effect == id) {
                return self.db()?.outcome(id);
            }
            if start.elapsed() >= timeout {
                return Err(Error::UnknownOutcome);
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
    fn ensure_artifact(&mut self, id: Id) -> Result<()> {
        let t = self.state.get(id)?;
        if t.artifact.is_none() {
            let a = match disk::create(&self.profile, t, self.state.roots[t.spec.root as usize]) {
                Ok(a) => a,
                Err(e) => return self.block(id, e),
            };
            let mut s = self.state.clone();
            self.config.observer.at(Point::AfterStageSync)?;
            s.edit(id)?.artifact = Some(a);
            self.save(s, Change::Prepared(id), None)?;
        }
        Ok(())
    }
    pub fn credits_used(&self) -> usize {
        self.reads.len() + self.writes.len()
    }
    /// Acquire before reading. One outstanding block per task, at most eight globally.
    pub fn lease(&mut self, id: Id) -> Result<Lease> {
        self.ready()?;
        if self.credits_used() >= self.config.writer_slots
            || self.writes.contains_key(&id)
            || self.reads.contains_key(&id)
        {
            return Err(Error::Busy);
        }
        let t = self.state.get(id)?;
        if t.view.phase != Phase::Transferring || t.view.durable >= t.spec.length {
            return Err(Error::InvalidTransition);
        }
        let now = self.config.clock.millis();
        let rate = t.spec.bytes_per_second;
        let local = self
            .buckets
            .entry(id)
            .or_insert_with(|| Bucket::new(rate, now));
        let n = (t.spec.length - t.view.durable)
            .min(BLOCK as u64)
            .min(
                self.global
                    .available(self.state.limits.bytes_per_second, now),
            )
            .min(local.available(rate, now));
        if n == 0 {
            return Err(Error::Busy);
        }
        let lease = Lease {
            task: id,
            epoch: t.view.epoch,
            generation: t.view.generation,
            id: Id::new()?,
            offset: t.view.durable,
            length: n as usize,
        };
        local.spend(n);
        self.global.spend(n);
        self.ensure_artifact(id)?;
        self.reads.insert(id, lease);
        Ok(lease)
    }
    pub fn deliver(&mut self, l: Lease, bytes: Vec<u8>) -> Result<()> {
        self.ready()?;
        if self.reads.get(&l.task) != Some(&l) {
            return Err(Error::InvalidTransition);
        }
        self.reads.remove(&l.task);
        if bytes.len() != l.length || bytes.capacity() > BLOCK {
            return self.block(l.task, Error::Protocol);
        }
        let t = self.state.get(l.task)?.clone();
        let profile = self.profile.clone();
        let observer = self.config.observer.clone();
        let handle =
            thread::Builder::new().spawn(move || disk::write(&profile, &t, &bytes, &*observer))?;
        self.writes.insert(l.task, handle);
        Ok(())
    }
    pub fn source_failed(&mut self, l: Lease, e: Error) -> Result<()> {
        if !matches!(
            e,
            Error::Timeout | Error::Remote | Error::Protocol | Error::Identity
        ) {
            return Err(Error::InvalidInput);
        }
        if self.reads.get(&l.task) != Some(&l) {
            return Err(Error::InvalidTransition);
        }
        self.reads.remove(&l.task);
        self.block(l.task, e)
    }
    pub fn poll(&mut self) -> Result<usize> {
        if self.poisoned {
            return Err(Error::DrainFailed);
        }
        let done: Vec<_> = self
            .writes
            .iter()
            .filter(|(_, w)| w.is_finished())
            .map(|(&id, _)| id)
            .collect();
        for &id in &done {
            let result = self
                .writes
                .remove(&id)
                .ok_or(Error::Internal)?
                .join()
                .unwrap_or(Err(Error::DrainFailed));
            let mut s = self.state.clone();
            let t = s.edit(id)?;
            let change = match result {
                Ok(x) => {
                    t.view.durable = x.end;
                    t.extents.push(x);
                    if t.finish_stop() {
                        s.tasks.remove(s.index(id)?);
                    }
                    Change::Checkpoint(id)
                }
                Err(e) => {
                    self.failed_drain |= self.closing || t.view.phase == Phase::Stopping;
                    t.fail(e);
                    Change::Blocked(id, e)
                }
            };
            s.schedule()?;
            let checkpoint = matches!(change, Change::Checkpoint(_));
            self.save(s, change, None)?;
            if checkpoint {
                self.config.observer.at(Point::AfterCheckpoint)?;
            }
        }
        Ok(done.len())
    }
    pub fn drain(&mut self, timeout: Duration) -> Result<()> {
        let start = Instant::now();
        while !self.writes.is_empty() {
            self.poll()?;
            if self.writes.is_empty() {
                break;
            }
            if start.elapsed() >= timeout {
                return Err(Error::Timeout);
            }
            thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }
    fn block<T>(&mut self, id: Id, e: Error) -> Result<T> {
        let mut s = self.state.clone();
        s.edit(id)?.fail(e);
        s.schedule()?;
        self.save(s, Change::Blocked(id, e), None)?;
        Err(e)
    }
    fn complete(t: &mut queue::Task, p: Publication) {
        t.view.result = Some(p);
        t.view.phase = Phase::Completed;
        t.view.recovery = false;
        t.view.error = None;
        t.admission = None;
        t.intent = None;
    }
    /// Verify the whole payload, durably prepare the target, then publish once.
    pub fn finish(&mut self, id: Id) -> Result<Publication> {
        self.ready()?;
        let t = self.state.get(id)?;
        if t.view.phase != Phase::Transferring
            || t.view.durable != t.spec.length
            || self.writes.contains_key(&id)
        {
            return Err(Error::InvalidTransition);
        }
        self.ensure_artifact(id)?;
        if let Err(e) = disk::verify_stage(&self.profile, self.state.get(id)?) {
            return self.block(id, e);
        }
        let mut first = 0;
        loop {
            let t = self.state.get(id)?;
            let p = match disk::select(&self.profile, t, &self.state.tasks, first) {
                Ok(p) => p,
                Err(e) => return self.block(id, e),
            };
            let mut s = self.state.clone();
            let t = s.edit(id)?;
            t.intent = Some(p);
            t.view.phase = Phase::Publishing;
            self.config.observer.at(Point::BeforeIntent)?;
            self.save(s, Change::Prepared(id), None)?;
            self.config.observer.at(Point::AfterIntent)?;
            let t = self.state.get(id)?;
            match disk::publish(&self.profile, t, &*self.config.observer) {
                Ok(()) => {}
                Err(Error::ExistingTarget) if t.spec.conflict == Conflict::KeepBoth => {
                    first = p.copy + 1;
                    continue;
                }
                Err(e) => return self.block(id, e),
            }
            self.config.observer.at(Point::BeforePublished)?;
            let mut s = self.state.clone();
            Self::complete(s.edit(id)?, p);
            s.schedule()?;
            self.save(s, Change::Published(id, p), None)?;
            self.config.observer.at(Point::AfterPublished)?;
            return Ok(p);
        }
    }
    pub fn shutdown(&mut self, timeout: Duration) -> Shutdown {
        if self.store.is_none() {
            return Shutdown::Clean;
        }
        self.closing = true;
        self.reads.clear();
        let mut stop = || -> Result<()> {
            self.drain(timeout)?;
            if self.failed_drain || self.state.tasks.iter().any(|t| t.intent.is_some()) {
                return Err(Error::DrainFailed);
            }
            let mut s = self.state.clone();
            for t in &mut s.tasks {
                t.stop_for_recovery();
            }
            s.schedule()?;
            self.save(s, Change::Stopped, None)?;
            self.secrets.clear();
            self.store.take();
            self.lock.take();
            Ok(())
        };
        match stop() {
            Ok(()) => Shutdown::Clean,
            Err(cause) => Shutdown::Incomplete {
                pending: self.writes.len(),
                cause,
            },
        }
    }
}

#[cfg(feature = "http")]
impl Engine {
    /// Initialize a missing profile below an existing directory. Never replace an
    /// existing profile after a failed open.
    pub fn http_open(path: &Path, config: Config) -> Result<Self> {
        if path.try_exists()? {
            return Self::open(path, config);
        }
        let parent = Dir::profile(path.parent().ok_or(Error::UnsafePath)?)?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::UnsafePath)?;
        validate_name(name)?;
        let dir = parent.child(name, true)?;
        if Dir::profile(path)?.id()? != dir.id()? {
            return Err(Error::Identity);
        }
        Self::create(path, config)
    }
    pub(crate) fn http_rate_cap(&self) -> Option<u64> {
        self.state.limits.bytes_per_second
    }
    pub(crate) fn http_store(&self) -> Result<&Store> {
        self.ready()?;
        self.store.as_ref().ok_or(Error::InvalidTransition)
    }
    pub(crate) fn http_admission(&self, queue_while_held: bool) -> Result<(&Store, bool)> {
        self.ready()?;
        if (self.state.global && !queue_while_held)
            || self.state.tasks.iter().any(|t| {
                matches!(
                    t.view.phase,
                    Phase::Transferring | Phase::Queued | Phase::Publishing | Phase::Stopping
                )
            })
            || !self.normal.is_empty()
            || !self.urgent.is_empty()
        {
            return Err(Error::Busy);
        }
        Ok((
            self.store.as_ref().ok_or(Error::InvalidTransition)?,
            self.state.global,
        ))
    }
    pub(crate) fn http_profile_contains(&self, p: &Path) -> Result<bool> {
        let id = self.profile.id()?;
        for component in p.ancestors().take_while(|q| q.parent().is_some()) {
            if Dir::profile(component)?.id()? == id {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
