use serde::{Deserialize, Serialize};

pub const API_MAJOR: u16 = 1;
pub const BLOCK: usize = 256 * 1024;
pub const HISTORY: u64 = 10_000;
pub const SUBSCRIBER: u64 = 1024;
pub const COMMANDS: usize = 256;
pub const STOPS: usize = 32;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Id(pub [u8; 16]);

impl Id {
    pub fn new() -> Result<Self> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|_| Error::Internal)?;
        Ok(Self(bytes))
    }

    pub(crate) fn hex(self) -> String {
        format!("{:032x}", u128::from_be_bytes(self.0))
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Error {
    InvalidInput,
    UnsupportedVersion,
    UnsafePath,
    IdConflict,
    StaleRevision,
    Busy,
    NeedsVictim,
    ProfileLocked,
    InvalidTransition,
    AlreadyCompleted,
    ResetRequired,
    ExistingTarget,
    SecretRequired,
    Denied,
    Timeout,
    Remote,
    Protocol,
    Identity,
    DiskFull,
    SharingViolation,
    Storage,
    HashMismatch,
    Internal,
    DrainFailed,
    RecoveryConflict,
    CorruptStore,
    SchemaTooNew,
    MissingResult,
    UnknownOutcome,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Class {
    Input,
    Unsupported,
    Conflict,
    State,
    Policy,
    Auth,
    Transport,
    Remote,
    Protocol,
    Identity,
    Storage,
    Integrity,
    Internal,
    Recovery,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Action {
    Correct,
    Refresh,
    Decide,
    Provide,
    Retry,
    Recheck,
    Isolate,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Stage {
    Command,
    Source,
    Write,
    Verify,
    Recover,
    Stop,
    Publish,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: Error,
    pub class: Class,
    pub stage: Stage,
    pub action: Action,
    pub retryable: bool,
}

impl Error {
    pub fn diagnostic(self) -> Diagnostic {
        use Action::*;
        use Error::*;
        use Stage::*;
        let (class, stage, action) = match self {
            InvalidInput => (Class::Input, Command, Correct),
            UnsupportedVersion => (Class::Unsupported, Command, Correct),
            IdConflict | StaleRevision | ProfileLocked | NeedsVictim => {
                (Class::Conflict, Command, Refresh)
            }
            ExistingTarget => (Class::Conflict, Publish, Decide),
            Busy => (Class::State, Command, Retry),
            InvalidTransition | AlreadyCompleted | ResetRequired | UnknownOutcome => {
                (Class::State, Command, Refresh)
            }
            UnsafePath | Denied => (Class::Policy, Command, Decide),
            SecretRequired => (Class::Auth, Source, Provide),
            Timeout => (Class::Transport, Source, Retry),
            Remote => (Class::Remote, Source, Retry),
            Protocol => (Class::Protocol, Source, Decide),
            Identity => (Class::Identity, Verify, Decide),
            DiskFull | SharingViolation | Storage => (Class::Storage, Write, Recheck),
            HashMismatch => (Class::Integrity, Verify, Recheck),
            Internal => (Class::Internal, Command, Isolate),
            DrainFailed => (Class::Recovery, Stop, Isolate),
            RecoveryConflict | CorruptStore | SchemaTooNew | MissingResult => {
                (Class::Recovery, Recover, Isolate)
            }
        };
        Diagnostic {
            code: self,
            class,
            stage,
            action,
            retryable: action == Retry,
        }
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        if cfg!(windows) && e.raw_os_error() == Some(32) {
            return Self::SharingViolation;
        }
        match e.kind() {
            std::io::ErrorKind::AlreadyExists => Self::ExistingTarget,
            std::io::ErrorKind::StorageFull => Self::DiskFull,
            _ => Self::Storage,
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Priority {
    High,
    Normal,
    Low,
}

/// Non-sensitive, built-in layouts. No untrusted pathname crosses this boundary.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Layout {
    File,
    Bare,
    Archive,
    TreeV1,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Conflict {
    #[default]
    KeepBoth,
    Ask,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskSpec {
    pub layout: Layout,
    pub root: u8,
    pub length: u64,
    pub sha256: [u8; 32],
    pub priority: Priority,
    pub hold: bool,
    pub conflict: Conflict,
    pub bytes_per_second: Option<u64>,
    pub secret: Option<Id>,
}
impl TaskSpec {
    pub fn file(length: u64, sha256: [u8; 32]) -> Self {
        Self {
            layout: Layout::File,
            root: 0,
            length,
            sha256,
            priority: Priority::Normal,
            hold: false,
            conflict: Conflict::KeepBoth,
            bytes_per_second: None,
            secret: None,
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub active: u8,
    pub bytes_per_second: Option<u64>,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            active: 2,
            bytes_per_second: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Command {
    Add(TaskSpec),
    AddBatch(Vec<TaskSpec>),
    MoveBefore(Id, Id),
    SetPriority(Id, Priority),
    Defer(Id),
    StartNow { id: Id, replace: Option<Id> },
    SetLimits(Limits),
    PauseAll,
    ResumeAll,
    Pause(Id),
    Resume(Id),
    StartOnly(Id),
    Cancel(Id),
    RemoveRecord(Id),
    Retry(Id),
    ProvideSecret(Id, Id),
    ResolveConflict(Id),
}
impl Command {
    pub(crate) fn target(&self) -> Option<Id> {
        use Command::*;
        Some(match *self {
            MoveBefore(i, _)
            | SetPriority(i, _)
            | Defer(i)
            | StartNow { id: i, .. }
            | Pause(i)
            | Resume(i)
            | StartOnly(i)
            | Cancel(i)
            | RemoveRecord(i)
            | Retry(i)
            | ProvideSecret(i, _)
            | ResolveConflict(i) => i,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub major: u16,
    pub request: Id,
    pub revision: Option<u64>,
    pub version: Option<u64>,
    pub command: Command,
}
impl Envelope {
    pub fn new(command: Command) -> Result<Self> {
        Ok(Self {
            major: API_MAJOR,
            request: Id::new()?,
            revision: None,
            version: None,
            command,
        })
    }
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Disposition {
    Applied,
    Pending,
    NoChange,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub request: Id,
    pub tasks: Vec<Id>,
    pub revision: u64,
    pub disposition: Disposition,
    pub effect: Option<Id>,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    Done,
    Failed(Error),
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Phase {
    Queued,
    Transferring,
    Stopping,
    Paused,
    Blocked,
    Canceled,
    Failed,
    Publishing,
    Completed,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Publication {
    pub id: Id,
    pub copy: u8,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskView {
    pub id: Id,
    pub version: u64,
    pub epoch: u64,
    pub generation: u64,
    pub phase: Phase,
    pub priority: Priority,
    pub rank: Option<usize>,
    pub manual: bool,
    pub group: bool,
    pub recovery: bool,
    pub durable: u64,
    pub total: Option<u64>,
    pub rate: Option<u64>,
    pub peers: Option<u32>,
    pub result: Option<Publication>,
    pub error: Option<Error>,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub incarnation: Id,
    pub revision: u64,
    pub ordinal: u16,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub major: u16,
    pub cursor: Cursor,
    pub global_hold: bool,
    pub limits: Limits,
    pub tasks: Vec<TaskView>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Change {
    Command(Id),
    Checkpoint(Id),
    Prepared(Id),
    Published(Id, Publication),
    Blocked(Id, Error),
    Recovered,
    DeletePrepared(Id),
    Deleted(Id),
    Stopped,
}
/// One complete post-image per revision, including removals and completed effects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub change: Change,
    pub after: Snapshot,
    pub finished: Vec<(Id, Outcome)>,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DeletePreview {
    pub task: Id,
    pub token: Id,
    pub revision: u64,
    pub bytes: u64,
    pub publication: Publication,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Capabilities {
    pub major: u16,
    pub offline_blocks: bool,
    pub http: bool,
    pub bittorrent: bool,
    pub persistent_secrets: bool,
    pub delete_single_result: bool,
}
pub fn capabilities() -> Capabilities {
    Capabilities {
        major: API_MAJOR,
        offline_blocks: true,
        http: false,
        bittorrent: false,
        persistent_secrets: false,
        delete_single_result: cfg!(windows),
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Lease {
    pub task: Id,
    pub epoch: u64,
    pub generation: u64,
    pub id: Id,
    pub offset: u64,
    pub length: usize,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Shutdown {
    Clean,
    Incomplete { pending: usize, cause: Error },
}

/// Deterministic injection points for the offline lab. No paths or payloads.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Point {
    AfterStageSync,
    BeforeWrite,
    ShortWrite,
    AfterWrite,
    BeforeSync,
    AfterSync,
    BeforeCheckpoint,
    AfterCheckpoint,
    BeforeReceipt,
    AfterCommit,
    BeforeIntent,
    AfterIntent,
    BeforeRename,
    AfterRename,
    BeforeDirectorySync,
    AfterDirectorySync,
    BeforePublished,
    AfterPublished,
    Recovery,
}
pub trait Observer: Send + Sync {
    fn at(&self, _point: Point) -> Result<()> {
        Ok(())
    }
}
impl Observer for () {}
pub trait Clock: Send + Sync {
    fn millis(&self) -> u64;
}
impl Clock for std::time::Instant {
    fn millis(&self) -> u64 {
        self.elapsed().as_millis().min(u64::MAX as u128) as u64
    }
}
