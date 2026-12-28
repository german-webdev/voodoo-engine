use crate::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Identity(pub u64, pub u64);
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Artifact {
    // Older profiles used the task ID for the stage directory.
    #[serde(default)]
    pub stage_key: Option<Id>,
    pub root: Identity,
    pub stage: Identity,
    pub payload: Identity,
    pub files: Vec<Identity>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Extent {
    pub end: u64,
    pub digest: [u8; 32],
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Stop {
    Pause,
    Requeue,
    Cancel,
    Remove,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Task {
    pub view: TaskView,
    pub spec: TaskSpec,
    pub artifact: Option<Artifact>,
    pub extents: Vec<Extent>,
    pub intent: Option<Publication>,
    pub admission: Option<u64>,
    skipped: u64,
    #[serde(default)]
    arrival: (u64, u8),
    stopping: Option<Stop>,
}
impl Task {
    fn new(spec: TaskSpec, arrival: (u64, u8)) -> Result<Self> {
        if spec.length > i64::MAX as u64
            || spec.root >= 8
            || spec.bytes_per_second == Some(0)
            || (spec.layout == Layout::TreeV1 && spec.length != 524288)
        {
            return Err(Error::InvalidInput);
        }
        let view = TaskView {
            id: Id::new()?,
            version: 0,
            epoch: 0,
            generation: 1,
            phase: Phase::Queued,
            priority: spec.priority,
            rank: None,
            manual: spec.hold,
            group: false,
            recovery: false,
            durable: 0,
            total: Some(spec.length),
            rate: None,
            peers: None,
            result: None,
            error: None,
        };
        Ok(Self {
            view,
            spec,
            artifact: None,
            extents: Vec::new(),
            intent: None,
            admission: None,
            skipped: 0,
            arrival,
            stopping: None,
        })
    }
    pub fn id(&self) -> Id {
        self.view.id
    }
    fn waiting(&self) -> bool {
        matches!(self.view.phase, Phase::Queued | Phase::Paused)
    }
    pub fn busy(&self) -> bool {
        self.admission.is_some()
    }
    pub fn fail(&mut self, code: Error) {
        self.admission = None;
        self.stopping = None;
        self.view.phase = Phase::Blocked;
        self.view.error = Some(code);
    }
    pub fn finish_stop(&mut self) -> bool {
        let Some(reason) = self.stopping.take() else {
            return false;
        };
        self.admission = None;
        self.view.phase = match reason {
            Stop::Cancel => Phase::Canceled,
            Stop::Remove => return true,
            Stop::Pause | Stop::Requeue => Phase::Queued,
        };
        false
    }
    pub fn removed(&self) -> bool {
        self.stopping == Some(Stop::Remove)
    }
    pub fn stop_for_recovery(&mut self) {
        self.admission = None;
        if self.view.phase == Phase::Transferring || self.view.phase == Phase::Publishing {
            self.view.phase = Phase::Queued;
        }
        if self.waiting() {
            self.view.recovery = true;
        }
    }
    fn request_stop(&mut self, reason: Stop, writing: bool) -> Result<bool> {
        if self.view.phase == Phase::Publishing {
            return Err(Error::AlreadyCompleted);
        }
        if self.removed() || (self.stopping == Some(Stop::Cancel) && reason != Stop::Remove) {
            return Err(Error::InvalidTransition);
        }
        self.stopping = Some(reason);
        if writing {
            self.view.phase = Phase::Stopping;
            Ok(false)
        } else {
            Ok(self.finish_stop())
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Pending {
    pub effect: Id,
    pub tasks: Vec<Id>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct State {
    pub incarnation: Id,
    pub revision: u64,
    pub global: bool,
    pub limits: Limits,
    pub tasks: Vec<Task>,
    pub roots: Vec<Identity>,
    admissions: u64,
    next: Option<Id>,
    replacement: Option<(Id, Id)>,
    pub pending: Vec<Pending>,
}
impl State {
    pub fn new(roots: Vec<Identity>) -> Result<Self> {
        Ok(Self {
            incarnation: Id::new()?,
            revision: 0,
            global: false,
            limits: Limits::default(),
            tasks: vec![],
            roots,
            admissions: 0,
            next: None,
            replacement: None,
            pending: vec![],
        })
    }
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            major: API_MAJOR,
            cursor: Cursor {
                incarnation: self.incarnation,
                revision: self.revision,
                ordinal: 0,
            },
            global_hold: self.global,
            limits: self.limits,
            tasks: self.tasks.iter().map(|t| t.view.clone()).collect(),
        }
    }
    pub fn index(&self, id: Id) -> Result<usize> {
        self.tasks
            .iter()
            .position(|t| t.id() == id)
            .ok_or(Error::InvalidTransition)
    }
    pub fn get(&self, id: Id) -> Result<&Task> {
        Ok(&self.tasks[self.index(id)?])
    }
    pub fn edit(&mut self, id: Id) -> Result<&mut Task> {
        let i = self.index(id)?;
        Ok(&mut self.tasks[i])
    }
    fn insert(&mut self, task: Task) {
        let pos = self
            .tasks
            .iter()
            .position(|t| t.waiting() && t.view.priority as u8 > task.view.priority as u8)
            .unwrap_or(self.tasks.len());
        self.tasks.insert(pos, task);
    }
    fn stop(&mut self, id: Id, reason: Stop, writes: &HashSet<Id>) -> Result<()> {
        if self.edit(id)?.request_stop(reason, writes.contains(&id))? {
            self.tasks.remove(self.index(id)?);
        }
        Ok(())
    }
    pub fn apply(
        &mut self,
        e: &Envelope,
        writes: &HashSet<Id>,
        secrets: &HashSet<Id>,
    ) -> Result<Vec<Id>> {
        use Command::*;
        let mut ids = Vec::new();
        if e.revision.is_some_and(|r| r != self.revision) {
            return Err(Error::StaleRevision);
        }
        if let Some(id) = e.command.target() {
            let t = self.get(id)?;
            if e.version.is_some_and(|v| v != t.view.version) {
                return Err(Error::StaleRevision);
            }
            if t.removed() {
                return Err(Error::InvalidTransition);
            }
            if matches!(t.view.phase, Phase::Publishing | Phase::Completed)
                && !matches!(e.command, RemoveRecord(_))
            {
                return Err(Error::AlreadyCompleted);
            }
            ids.push(id);
        } else if e.version.is_some() {
            return Err(Error::InvalidInput);
        }
        match &e.command {
            Add(_) | AddBatch(_) => {
                let specs = match &e.command {
                    Add(s) => std::slice::from_ref(s),
                    AddBatch(v) => v.as_slice(),
                    _ => unreachable!(),
                };
                if specs.is_empty() || specs.len() > 100 {
                    return Err(Error::InvalidInput);
                }
                for spec in specs {
                    if spec.secret.is_some_and(|k| !secrets.contains(&k)) {
                        return Err(Error::SecretRequired);
                    }
                    let t = Task::new(spec.clone(), (self.revision, ids.len() as u8))?;
                    ids.push(t.id());
                    self.insert(t);
                }
            }
            MoveBefore(id, before) => {
                if !self.get(*id)?.waiting() || !self.get(*before)?.waiting() || id == before {
                    return Err(Error::InvalidTransition);
                }
                self.clear_preference(*id)?;
                let t = self.tasks.remove(self.index(*id)?);
                self.tasks.insert(self.index(*before)?, t);
                if self.tasks.iter().find(|t| t.waiting()).map(Task::id) == Some(*id) {
                    self.next = Some(*id);
                }
            }
            SetPriority(id, p) => {
                if !self.get(*id)?.waiting() {
                    return Err(Error::InvalidTransition);
                }
                self.clear_preference(*id)?;
                let mut t = self.tasks.remove(self.index(*id)?);
                t.view.priority = *p;
                t.spec.priority = *p;
                self.insert(t);
            }
            Defer(id) => {
                if !matches!(
                    self.get(*id)?.view.phase,
                    Phase::Transferring | Phase::Queued
                ) {
                    return Err(Error::InvalidTransition);
                }
                self.clear_preference(*id)?;
                self.stop(*id, Stop::Requeue, writes)?;
                let t = self.tasks.remove(self.index(*id)?);
                self.tasks.push(t);
            }
            StartNow { id, replace } => {
                if self.get(*id)?.view.phase != Phase::Queued || self.replacement.is_some() {
                    return Err(Error::InvalidTransition);
                }
                if self.active() >= self.limits.active as usize {
                    let victim = replace.ok_or(Error::NeedsVictim)?;
                    if e.revision.is_none() || self.get(victim)?.view.phase != Phase::Transferring {
                        return Err(Error::StaleRevision);
                    }
                    self.stop(victim, Stop::Requeue, writes)?;
                    let t = self.tasks.remove(self.index(victim)?);
                    self.tasks.insert(0, t);
                    self.replacement = Some((*id, victim));
                    ids.push(victim);
                } else {
                    self.next = Some(*id);
                }
            }
            SetLimits(l) => {
                if !(1..=8).contains(&l.active) || l.bytes_per_second == Some(0) {
                    return Err(Error::InvalidInput);
                }
                self.limits = *l;
                let mut active: Vec<_> = self
                    .tasks
                    .iter()
                    .filter_map(|t| Some((t.admission?, t.id())))
                    .collect();
                active.sort_unstable_by_key(|x| x.0);
                for (_, id) in active.into_iter().skip(l.active as usize).rev() {
                    if self.get(id)?.view.phase == Phase::Transferring {
                        self.stop(id, Stop::Requeue, writes)?;
                    }
                }
            }
            PauseAll => {
                self.global = true;
                for t in &mut self.tasks {
                    if t.view.phase == Phase::Transferring {
                        t.request_stop(Stop::Pause, writes.contains(&t.id()))?;
                    }
                }
            }
            ResumeAll => {
                self.global = false;
                for t in &mut self.tasks {
                    t.view.group = false;
                    t.view.recovery = false;
                }
            }
            Pause(id) => {
                let t = self.edit(*id)?;
                if !t.waiting() && !t.busy() {
                    return Err(Error::InvalidTransition);
                }
                t.view.manual = true;
                self.stop(*id, Stop::Pause, writes)?;
            }
            Resume(id) | StartOnly(id) => {
                if matches!(e.command, StartOnly(_)) {
                    if !self.global {
                        return Err(Error::InvalidTransition);
                    }
                    self.global = false;
                    for t in &mut self.tasks {
                        if t.waiting() || t.busy() {
                            t.view.group = t.id() != *id;
                        }
                    }
                }
                let t = self.edit(*id)?;
                if !t.waiting() && !t.busy() || t.stopping == Some(Stop::Cancel) {
                    return Err(Error::InvalidTransition);
                }
                t.view.manual = false;
                t.view.recovery = false;
                t.view.group = false;
                if t.stopping.is_some() {
                    t.stopping = Some(Stop::Requeue);
                }
            }
            Cancel(id) => {
                if self.get(*id)?.view.phase == Phase::Blocked {
                    return Err(Error::InvalidTransition);
                }
                self.stop(*id, Stop::Cancel, writes)?;
            }
            RemoveRecord(id) => self.stop(*id, Stop::Remove, writes)?,
            Retry(id) => {
                let t = self.edit(*id)?;
                if t.view.result.is_some()
                    || t.intent.is_some()
                    || t.extents.last().is_some_and(|x| x.end != t.view.durable)
                {
                    return Err(Error::RecoveryConflict);
                }
                if !matches!(t.view.phase, Phase::Failed | Phase::Canceled)
                    && !matches!(
                        t.view.error,
                        Some(
                            Error::Storage
                                | Error::SharingViolation
                                | Error::DiskFull
                                | Error::Timeout
                                | Error::Remote
                        )
                    )
                {
                    return Err(Error::InvalidTransition);
                }
                t.view.phase = Phase::Queued;
                t.view.error = None;
                t.view.recovery = false;
            }
            ProvideSecret(id, key) => {
                let t = self.edit(*id)?;
                if t.view.error != Some(Error::SecretRequired) || !secrets.contains(key) {
                    return Err(Error::SecretRequired);
                }
                t.spec.secret = Some(*key);
                t.view.error = None;
                t.view.recovery = true;
                t.view.phase = Phase::Paused;
            }
            ResolveConflict(id) => {
                let t = self.edit(*id)?;
                if t.view.error != Some(Error::ExistingTarget) {
                    return Err(Error::InvalidTransition);
                }
                t.spec.conflict = Conflict::KeepBoth;
                t.view.error = None;
                t.view.phase = Phase::Queued;
            }
        }
        // A canceled task and a name conflict retain their own resolution
        // step across restarts. Ask for the missing secret only afterwards.
        for t in &mut self.tasks {
            if t.waiting() && t.spec.secret.is_some_and(|k| !secrets.contains(&k)) {
                t.fail(Error::SecretRequired);
            }
        }
        self.schedule()?;
        Ok(ids)
    }
    fn clear_preference(&mut self, id: Id) -> Result<()> {
        if self.next == Some(id) {
            self.next = None;
        }
        self.edit(id)?.skipped = 0;
        Ok(())
    }
    pub fn active(&self) -> usize {
        self.tasks.iter().filter(|t| t.busy()).count()
    }
    pub fn schedule(&mut self) -> Result<()> {
        for t in &mut self.tasks {
            if t.waiting() {
                t.view.phase = if self.global || t.view.manual || t.view.recovery || t.view.group {
                    Phase::Paused
                } else {
                    Phase::Queued
                };
            }
        }
        while self.active() < self.limits.active as usize {
            let ready = |t: &&Task| t.view.phase == Phase::Queued;
            let reserved = self
                .replacement
                .and_then(|(id, victim)| (!self.get(victim).is_ok_and(Task::busy)).then_some(id));
            if reserved.is_some() {
                self.replacement = None;
            }
            let held = self.replacement.map(|p| p.0);
            let mut candidates = self
                .tasks
                .iter()
                .filter(ready)
                .filter(|t| Some(t.id()) != held);
            let preferred = reserved.or_else(|| self.next.take());
            let Some(chosen) = candidates
                .clone()
                .find(|t| Some(t.id()) == preferred)
                .or_else(|| {
                    // High-priority arrivals may continually jump the queue.
                    // Break ties by the durable submission order, not rank.
                    candidates
                        .clone()
                        .filter(|t| t.skipped >= 10)
                        .min_by_key(|t| (std::cmp::Reverse(t.skipped), t.arrival))
                })
                .or_else(|| candidates.next())
                .map(Task::id)
            else {
                break;
            };
            for t in &mut self.tasks {
                if t.id() == chosen {
                    self.admissions = self.admissions.checked_add(1).ok_or(Error::Internal)?;
                    t.admission = Some(self.admissions);
                    t.skipped = 0;
                    t.view.epoch = t.view.epoch.checked_add(1).ok_or(Error::Internal)?;
                    t.view.phase = Phase::Transferring;
                } else if t.view.phase == Phase::Queued {
                    t.skipped = t.skipped.saturating_add(1);
                }
            }
        }
        let mut rank = 0;
        for t in &mut self.tasks {
            t.view.rank = t.waiting().then(|| {
                rank += 1;
                rank
            });
        }
        Ok(())
    }
    pub fn bump(&mut self, old: &Self) -> Result<Vec<(Id, Outcome)>> {
        self.revision = old.revision.checked_add(1).ok_or(Error::Internal)?;
        for t in &mut self.tasks {
            if old.get(t.id()).ok() != Some(&*t) {
                t.view.version = t.view.version.checked_add(1).ok_or(Error::Internal)?;
            }
        }
        let mut done = vec![];
        for p in std::mem::take(&mut self.pending) {
            let mut outcome = Outcome::Done;
            let mut wait = false;
            for id in &p.tasks {
                if let Ok(t) = self.get(*id) {
                    if t.view.phase == Phase::Stopping {
                        wait = true;
                    }
                    if let Some(e) = t.view.error {
                        outcome = Outcome::Failed(e);
                    }
                }
            }
            if wait {
                self.pending.push(p);
            } else {
                done.push((p.effect, outcome));
            }
        }
        Ok(done)
    }
}
