//! Evaluation boundary only. One owner per profile, one task generation per session.
//! No backend handles, raw events, paths from resume data or secrets cross into logs.
use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;
use std::sync::atomic::AtomicBool;

pub mod seed_options;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    V1,
    V2,
    Hybrid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Utp,
    Mixed,
}

pub struct Capabilities {
    pub build: String,
    pub features: Vec<String>,
    pub metainfo: Vec<Format>,
    pub magnets: Vec<Format>,
    pub transports: Vec<Transport>,
    pub private_isolation: bool,
    pub metadata_only: bool,
    pub selection: bool,
    pub recheck: bool,
    pub confined_storage: bool,
    pub versioned_resume: bool,
    pub independent_upload: bool,
    pub read_only_seed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Privacy {
    Unknown,
    Public,
    Private,
}

/// Consent belongs to a single source generation. Replacing it resets to Silent.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Discovery {
    #[default]
    Silent,
    /// A single, explicitly approved synthetic seed in the isolated lab.
    LabSeed,
    Tracker(u32),
    /// A public tracker and one bounded exchange with its peer.
    TrackerWithPex(u32),
    /// Explicit ordered private pair. The second is dormant until failure.
    PrivatePair(u32, u32),
    /// Explicit approval of the source's full tier list, public metainfo only.
    TrackerTiers,
    /// Both DHT and this fallback tracker must have explicit consent.
    DhtWithTracker(u32),
    Public {
        dht: bool,
        pex: bool,
    },
}

impl Discovery {
    /// A tracker index denotes exactly one approved endpoint of this source.
    /// On late private metadata, drain public activity and report prior exposure.
    pub fn authorize(self, privacy: Privacy, trackers: u32) -> Result<Self, Error> {
        match self {
            Self::LabSeed | Self::Public { .. } | Self::DhtWithTracker(_)
                if privacy == Privacy::Private =>
            {
                Err(Error::PrivateConflict)
            }
            Self::TrackerTiers if privacy != Privacy::Public || trackers == 0 => {
                Err(Error::Blocked)
            }
            Self::PrivatePair(i, j)
                if privacy != Privacy::Private || i == j || i >= trackers || j >= trackers =>
            {
                Err(Error::Blocked)
            }
            Self::TrackerWithPex(_) if privacy != Privacy::Public => Err(Error::Blocked),
            Self::Tracker(i) | Self::DhtWithTracker(i) | Self::TrackerWithPex(i)
                if i >= trackers =>
            {
                Err(Error::Blocked)
            }
            _ => Ok(self),
        }
    }
}

#[derive(Clone)]
pub struct Limits {
    pub metadata_bytes: usize,
    pub files: usize,
    pub pieces: usize,
    pub path_bytes: usize,
    pub payload_bytes: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct File {
    pub id: u32,
    pub components: Vec<String>,
    pub bytes: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Manifest {
    pub id: [u8; 32],
    pub format: Format,
    pub private: bool,
    pub files: Vec<File>,
    pub trackers: Vec<Vec<String>>,
}

pub struct Selection {
    pub manifest: [u8; 32],
    pub files: Vec<u32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Seed {
    #[default]
    Off,
    UntilStopped,
    Timed(NonZeroU64),
    Ratio(NonZeroU32),
    FirstOf {
        seconds: NonZeroU64,
        ratio_milli: NonZeroU32,
    },
}

impl Seed {
    /// Seconds and ratio thousandths. Zero leaves the corresponding bound open.
    pub fn limits(self) -> Option<[u64; 2]> {
        match self {
            Self::Off => None,
            Self::UntilStopped => Some([0, 0]),
            Self::Timed(seconds) => Some([seconds.get(), 0]),
            Self::Ratio(milli) => Some([0, u64::from(milli.get())]),
            Self::FirstOf {
                seconds,
                ratio_milli,
            } => Some([seconds.get(), u64::from(ratio_milli.get())]),
        }
    }
}

pub struct Policy {
    pub discovery: Discovery,
    pub transport: Transport,
    pub seed: Seed,
    /// None disables payload upload, including during download.
    pub upload_bytes_per_second: Option<NonZeroU64>,
}

pub struct Resume {
    pub build: String,
    pub version: u32,
    pub blob: Vec<u8>,
}

pub struct Grant<'a> {
    pub task: u64,
    pub epoch: u64,
    pub staging_root: &'a Path,
    pub resume: Option<&'a Resume>,
}

pub struct Sample {
    pub verified_selected: u64,
    pub uploaded: u64,
    pub seed_seconds: u64,
    pub peers: u32,
    pub state: State,
}

pub enum State {
    Ready,
    Running,
    Paused,
    Checking,
    Stalled(Stall),
    /// Drain the active grant before another task can take its slot.
    WaitingPeers,
    /// Storage credit exhausted. Drain without issuing more discovery requests.
    LocalLimited,
    Verified,
    Seeding,
    SeedStopped(Stop),
}

pub enum Stall {
    NoCandidates,
    ConnectFailed,
    ConnectedIdle,
    NoUsefulPieces,
    AfterProgress,
}

pub enum Stop {
    Disabled,
    Time,
    Ratio,
    Manual,
    Changed,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Blocked,
    PrivateConflict,
    Cancelled,
    Storage,
    Unconfirmed,
}

/// The host serializes commands. Implementations must also observe cancellation
/// during blocking operations and reject unsupported policy before doing I/O.
pub trait BtBackend {
    fn capabilities(&self) -> Capabilities;
    /// Local, bounded and offline. Preserve canonical identity and exclude pad files.
    fn inspect(&self, torrent: &[u8], limits: &Limits) -> Result<Manifest, Error>;
    /// Match all exact topics and stop before any payload requests.
    fn resolve(
        &mut self,
        magnet: &str,
        limits: &Limits,
        discovery: Discovery,
        cancel: &AtomicBool,
    ) -> Result<Manifest, Error>;
    /// Bind an inspected manifest to one generation. Leave work paused.
    fn prepare(
        &mut self,
        manifest: &Manifest,
        selection: Selection,
        grant: Grant<'_>,
        policy: Policy,
    ) -> Result<Box<dyn Session>, Error>;
}

pub trait Session {
    fn select_paused(&mut self, selection: Selection) -> Result<(), Error>;
    fn run(&mut self, epoch: u64) -> Result<(), Error>;
    fn sample(&self) -> Result<Sample, Error>;
    /// Drain sockets, callbacks and writes before acknowledging.
    fn pause(&mut self) -> Result<(), Error>;
    /// None requires a full recheck. A blob never grants paths or peer access.
    fn checkpoint(&mut self) -> Result<Option<Resume>, Error>;
    fn recheck(&mut self, cancel: &AtomicBool) -> Result<(), Error> {
        self.recheck_with_progress(cancel, &mut |_| {})
    }
    /// Read progress never grants verified credit. Cancellation drops the
    /// scan and leaves the session paused for a full retry.
    fn recheck_with_progress(
        &mut self,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(u64),
    ) -> Result<(), Error>;
    fn seed_policy(&self) -> Seed;
    fn seed_read_only(&mut self, published_root: &Path) -> Result<(), Error>;
    /// Called by the owner after publication. A disabled policy needs no
    /// read grant and has a terminal reason without starting a sender.
    fn start_published_seed(&mut self, published_root: &Path) -> Result<Option<Stop>, Error> {
        if self.seed_policy() == Seed::Off {
            return Ok(Some(Stop::Disabled));
        }
        self.seed_read_only(published_root)?;
        Ok(None)
    }
    /// Retire a paused seed into a fresh, trusted owner file. Success also
    /// releases the staging lease. Does not grant permission to reconnect.
    fn handoff_seed(&mut self, checkpoint: std::fs::File) -> Result<(), Error>;
    fn stop_seed(&mut self) -> Result<(), Error>;
    /// Retain the grant on failure. Only success permits owner teardown.
    fn shutdown(&mut self) -> Result<(), Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discovery_is_source_scoped() {
        let public = Discovery::Public {
            dht: true,
            pex: true,
        };
        for privacy in [Privacy::Unknown, Privacy::Private, Privacy::Public] {
            assert_eq!(
                Discovery::default().authorize(privacy, 1),
                Ok(Discovery::Silent)
            );
            assert_eq!(
                Discovery::Tracker(1).authorize(privacy, 1),
                Err(Error::Blocked)
            );
            assert_eq!(
                Discovery::Tracker(0).authorize(privacy, 1),
                Ok(Discovery::Tracker(0))
            );
        }
        assert_eq!(
            public.authorize(Privacy::Private, 1),
            Err(Error::PrivateConflict)
        );
        assert_eq!(public.authorize(Privacy::Unknown, 0), Ok(public));
        let pair = Discovery::PrivatePair(0, 1);
        let pex = Discovery::TrackerWithPex(0);
        assert_eq!(pair.authorize(Privacy::Private, 2), Ok(pair));
        assert_eq!(pex.authorize(Privacy::Public, 1), Ok(pex));
        for (discovery, privacy, count) in [
            (pair, Privacy::Unknown, 2),
            (pair, Privacy::Public, 2),
            (pair, Privacy::Private, 1),
            (Discovery::PrivatePair(0, 0), Privacy::Private, 2),
            (pex, Privacy::Unknown, 1),
            (pex, Privacy::Private, 1),
            (pex, Privacy::Public, 0),
        ] {
            assert_eq!(discovery.authorize(privacy, count), Err(Error::Blocked));
        }
        assert!(matches!(Seed::default(), Seed::Off));
    }
}
