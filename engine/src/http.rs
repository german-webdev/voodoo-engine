//! Blocking HTTP adapter for one idle engine owner. No source URL is persisted.
mod names;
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

    /// The caller can stop between writes. Resume replays a fresh response from byte zero
    /// and compares the entire existing prefix before extending it.
    pub fn download_http(
        &mut self,
        client: &mut Client,
        request: Download<'_>,
        stop: impl Fn() -> bool,
    ) -> std::result::Result<Status, Failure> {
        Client::validate(request.source).map_err(Failure::Transport)?;
        if stop() {
            return Err(Failure::Interrupted);
        }
        let rate = request
            .bytes_per_second
            .into_iter()
            .chain(self.http_rate_cap())
            .min();
        let store = self.http_store()?;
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
        let mut record = if let Some(id) = request.resume {
            let r = list
                .into_iter()
                .find(|r| r.view.id == id)
                .ok_or(Error::InvalidInput)?;
            if r.root != root_id
                || request.expected.is_some_and(|e| Some(e) != r.expected)
                || (r.private && !request.private)
            {
                return Err(Error::Identity.into());
            }
            if r.view.phase == Phase::Completed {
                return Err(Error::AlreadyCompleted.into());
            }
            r
        } else {
            let key = Id::new()?;
            let payload = root.file(&part(key), true, true)?;
            root.sync()?;
            let r = Record {
                view: Status {
                    id: new_id,
                    phase: Phase::Paused,
                    bytes: 0,
                    name: None,
                    verified: false,
                },
                root: root_id,
                key,
                file: identity(&payload)?,
                expected: request.expected,
                digest: None,
                private: request.private,
            };
            store.http_save(&r)?;
            r
        };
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
        let prefix = file.metadata()?.len();
        if prefix < record.view.bytes {
            return Err(Error::RecoveryConflict.into());
        }
        let mut bytes = 0;
        let mut digest = Sha256::new();
        let start = Instant::now();
        let mut local = None;
        let result =
            client.receive_until(request.source, record.expected.is_some(), &stop, |block| {
                let mut accept = || -> std::result::Result<(), Failure> {
                    let end = bytes + block.len() as u64;
                    if end > ve_http::MAX_BODY {
                        return Err(Failure::Transport(TransportError::Limit));
                    }
                    if let Some(rate) = rate {
                        let wait = Duration::from_secs_f64(end as f64 / rate as f64);
                        while start.elapsed() < wait && !stop() {
                            std::thread::sleep(Duration::from_millis(10))
                        }
                    }
                    if stop() {
                        return Err(Failure::Interrupted);
                    }
                    let check = prefix.saturating_sub(bytes).min(block.len() as u64) as usize;
                    if check > 0 {
                        let mut old = vec![0; check];
                        file.read_exact(&mut old)?;
                        if old != block[..check] {
                            return Err(Error::Identity.into());
                        }
                    }
                    file.write_all(&block[check..])?;
                    digest.update(block);
                    bytes = end;
                    Ok(())
                };
                accept().map_err(|e| {
                    local = Some(e);
                    TransportError::Sink
                })
            });
        file.sync_all()?;
        record.view.bytes = file.metadata()?.len();
        record.view.phase = Phase::Paused;
        record.view.name = None;
        record.view.verified = false;
        store.http_save(&record)?;
        if stop() {
            return Err(Failure::Interrupted);
        }
        let hints = result.map_err(|e| local.unwrap_or(Failure::Transport(e)))?;
        if bytes != record.view.bytes {
            return Err(Error::Identity.into());
        }
        let sum: [u8; 32] = digest.finalize().into();
        if record.expected.is_some_and(|x| x != sum) {
            return Err(Error::HashMismatch.into());
        }
        record.digest = Some(sum);
        drop(file);
        let name = names::choose(
            hints,
            request.stem,
            request.private || request.source.contains('?'),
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
