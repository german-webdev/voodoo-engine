//! Rust owner for a single isolated libtorrent lab worker.
//! The child retains immutable inspected bytes. Only bounded protocol messages
//! cross the process boundary, never a library handle or callback.
use crate::bt::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

mod handoff;

const MAX_INPUT: usize = 16 << 20;
const MAX_REPLY: u64 = 48 << 20;
const TICK: Duration = Duration::from_millis(20);
#[cfg(target_os = "linux")]
const BUILD: &str = "rasterbar-2.1.3/lab-worker-8/proc-fd-1";
#[cfg(not(target_os = "linux"))]
const BUILD: &str = "rasterbar-2.1.3/lab-worker-8";
type Result<T> = std::result::Result<T, Error>;

struct Request {
    bytes: Vec<u8>,
    terminal: bool,
}

struct Worker {
    child: Child,
    commands: Option<mpsc::SyncSender<Request>>,
    replies: mpsc::Receiver<Value>,
    pump: Option<thread::JoinHandle<()>>,
    retired: bool,
}

impl Worker {
    fn start(adapter: &Rasterbar) -> Result<Self> {
        let mut child = Command::new(&adapter.python)
            .args(["-I", "-S", "-B"])
            .arg(&adapter.script)
            .arg(&adapter.module)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Unsupported)?;
        let mut input = child.stdin.take().ok_or(Error::Unconfirmed)?;
        let mut output = BufReader::new(child.stdout.take().ok_or(Error::Unconfirmed)?);
        let (commands, requests) = mpsc::sync_channel::<Request>(1);
        let (sender, replies) = mpsc::sync_channel(1);
        // Keep both blocking pipe directions off the owner so cancellation
        // and deadlines also apply while sending large metainfo.
        let pump = thread::Builder::new()
            .spawn(move || {
                for request in requests {
                    if input.write_all(&request.bytes).is_err() {
                        break;
                    }
                    let mut line = Vec::new();
                    if output
                        .by_ref()
                        .take(MAX_REPLY)
                        .read_until(b'\n', &mut line)
                        .is_err()
                        || line.last() != Some(&b'\n')
                    {
                        break;
                    }
                    if request.terminal {
                        // Keep the EOF wait under the command deadline. A stale
                        // pause reply, a duplicate field or trailing output
                        // cannot stand in for one final acknowledgement.
                        drop(input);
                        let reply = terminal_reply(&line, matches!(output.fill_buf(), Ok([])));
                        // Let the owner reap a normally exiting worker even
                        // when its terminal frame failed validation.
                        let _ = sender.send(reply);
                        break;
                    }
                    let Ok(reply) = serde_json::from_slice::<Value>(&line) else {
                        break;
                    };
                    if !reply.is_object() || sender.send(reply).is_err() {
                        break;
                    }
                }
            })
            .map_err(|_| {
                let _ = child.kill();
                let _ = child.wait();
                Error::Unconfirmed
            })?;
        Ok(Self {
            child,
            commands: Some(commands),
            replies,
            pump: Some(pump),
            retired: false,
        })
    }

    fn call(&mut self, msg: Value, body: &[u8], cancel: Option<&AtomicBool>) -> Result<Value> {
        let result = self.exchange(&msg, body, cancel);
        if matches!(result, Err(Error::Unconfirmed)) {
            // Only the owner's fixed operation names can reach diagnostics.
            eprintln!("BT failure {}", msg["op"].as_str().unwrap_or("admit"));
        }
        result
    }

    fn exchange(&mut self, msg: &Value, body: &[u8], cancel: Option<&AtomicBool>) -> Result<Value> {
        if self.retired {
            return Err(Error::Unconfirmed);
        }
        let op = msg["op"].as_str();
        let mut bytes = msg.to_string().into_bytes();
        if bytes.len() >= 1 << 20 || body.len() > MAX_INPUT {
            return Err(Error::Invalid);
        }
        bytes.push(b'\n');
        bytes.extend_from_slice(body);
        self.commands
            .as_ref()
            .ok_or(Error::Unconfirmed)?
            .try_send(Request {
                bytes,
                terminal: op == Some("shutdown"),
            })
            .map_err(|_| Error::Unconfirmed)?;
        let mut until = Instant::now() + Duration::from_secs(30);
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                if matches!(op, Some("recheck" | "check_next")) {
                    // Let the current bounded read finish so the worker can
                    // acknowledge check_abort. A wedged read cannot release the grant.
                    until = until.min(Instant::now() + Duration::from_secs(1));
                } else {
                    self.abort();
                    return Err(Error::Cancelled);
                }
            }
            match self.replies.recv_timeout(TICK) {
                Ok(value) => {
                    let result = validate_reply(value, op);
                    if result.is_err() || op == Some("shutdown") {
                        self.wait_exit()?;
                    }
                    return result;
                }
                Err(RecvTimeoutError::Timeout) if Instant::now() < until => continue,
                _ => {
                    self.abort();
                    return Err(Error::Unconfirmed);
                }
            }
        }
    }

    fn wait_exit(&mut self) -> Result<()> {
        self.commands.take();
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| Error::Unconfirmed)? {
                self.retired = true;
                if let Some(pump) = self.pump.take() {
                    pump.join().map_err(|_| Error::Unconfirmed)?;
                }
                return status.success().then_some(()).ok_or(Error::Unconfirmed);
            }
            if Instant::now() >= until {
                self.abort();
                return Err(Error::Unconfirmed);
            }
            thread::sleep(TICK);
        }
    }

    fn stop(&mut self) -> Result<()> {
        self.call(json!({"op":"shutdown"}), &[], None)?;
        Ok(())
    }

    fn abort(&mut self) {
        self.commands.take();
        let _ = self.child.kill();
        self.retired = self.child.wait().is_ok();
        if self.retired
            && let Some(pump) = self.pump.take()
        {
            let _ = pump.join();
        }
    }
}

fn terminal_reply(line: &[u8], eof: bool) -> Value {
    let Some(body) = line.strip_suffix(b"\n") else {
        return Value::Null;
    };
    let body = body.strip_suffix(b"\r").unwrap_or(body);
    if eof && body == br#"{"retired":8}"# {
        serde_json::from_slice(body).unwrap_or(Value::Null)
    } else {
        Value::Null
    }
}

fn validate_reply(value: Value, op: Option<&str>) -> Result<Value> {
    let fields = value.as_object().ok_or(Error::Unconfirmed)?;
    if fields.contains_key("error") {
        return Err(match (fields.len(), value["error"].as_str()) {
            (1, Some("invalid")) => Error::Invalid,
            (1, Some("private")) => Error::PrivateConflict,
            (1, Some("cancelled")) => Error::Cancelled,
            _ => Error::Unconfirmed,
        });
    }
    let keys: &[&str] = match op {
        Some("shutdown") => {
            if value["retired"] != 8 {
                return Err(Error::Unconfirmed);
            }
            &["retired"]
        }
        None => &[
            "identity",
            "digest",
            "v1",
            "v2",
            "private",
            "files",
            "trackers",
            "reservable",
            #[cfg(target_os = "linux")]
            "storage",
        ],
        Some("prepare") => {
            if value["staging_id"]
                .as_str()
                .is_none_or(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(Error::Unconfirmed);
            }
            &["staging_id"]
        }
        Some("seed_sample") => {
            if value["uploaded"].as_u64().is_none()
                || value["elapsed"].as_u64().is_none()
                || ["file_id", "staging_id"].iter().any(|key| {
                    value[*key]
                        .as_str()
                        .is_none_or(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
                })
                || !matches!(value["peers"].as_u64(), Some(0 | 1))
                || !matches!(
                    value["state"].as_str(),
                    Some("seeding" | "changed" | "manual" | "ratio" | "time" | "failed")
                )
            {
                return Err(Error::Unconfirmed);
            }
            &[
                "uploaded",
                "elapsed",
                "file_id",
                "staging_id",
                "state",
                "peers",
            ]
        }
        Some("recheck" | "check_next") => {
            if !value["read"].is_null() && value["read"].as_u64().is_none_or(|n| n == 0) {
                return Err(Error::Unconfirmed);
            }
            &["read"]
        }
        Some("sample") => {
            if !value["done"].is_boolean()
                || match value["stall"].as_str() {
                    Some("none") => false,
                    Some(
                        "no_candidates" | "waiting_peers" | "local_limited" | "connect_failed",
                    ) => value["done"] == true || value["peers"] != 0,
                    Some("connected_idle" | "no_useful_pieces") => {
                        value["done"] == true || value["peers"] == 0
                    }
                    Some("after_progress") => value["done"] == true,
                    _ => true,
                }
                || value["verified"].as_u64().is_none()
                || value["uploaded"].as_u64().is_none()
                || value["peers"]
                    .as_u64()
                    .is_none_or(|n| u32::try_from(n).is_err())
            {
                return Err(Error::Unconfirmed);
            }
            &["verified", "peers", "uploaded", "done", "stall"]
        }
        Some(_) => &[],
    };
    if keys.len() != fields.len() || keys.iter().any(|key| !fields.contains_key(*key)) {
        return Err(Error::Unconfirmed);
    }
    Ok(value)
}

#[test]
fn require_exact_acknowledgement() {
    for ending in ["\n", "\r\n"] {
        let line = format!("{{\"retired\":8}}{ending}");
        assert_eq!(terminal_reply(line.as_bytes(), true), json!({"retired": 8}));
        assert_eq!(terminal_reply(line.as_bytes(), false), Value::Null);
    }
    for invalid in [
        b"{}\n".as_slice(),
        b"{\"retired\":8}",
        b"{\"retired\":8}\r\r\n",
    ] {
        assert_eq!(terminal_reply(invalid, true), Value::Null);
    }
    assert!(validate_reply(json!({"retired":8}), Some("shutdown")).is_ok());
    for bad in [
        json!({}),
        json!({"retired":7}),
        json!({"retired":8,"extra":true}),
    ] {
        assert_eq!(
            validate_reply(bad, Some("shutdown")),
            Err(Error::Unconfirmed)
        );
    }
    assert_eq!(
        validate_reply(
            json!({"done":1,"verified":2,"uploaded":0,"peers":1,"stall":"none"}),
            Some("sample")
        ),
        Err(Error::Unconfirmed)
    );
    for op in ["recheck", "check_next"] {
        for good in [json!({"read":null}), json!({"read":1})] {
            assert!(validate_reply(good, Some(op)).is_ok());
        }
        for bad in [
            json!({}),
            json!({"read":0}),
            json!({"read":false}),
            json!({"read":1,"done":true}),
        ] {
            assert_eq!(validate_reply(bad, Some(op)), Err(Error::Unconfirmed));
        }
    }
    let idle = json!({"done":false,"verified":0,"uploaded":0,"peers":0,"stall":"no_candidates"});
    assert!(validate_reply(idle.clone(), Some("sample")).is_ok());
    for (field, value) in [
        ("done", json!(true)),
        ("peers", json!(1)),
        ("stall", json!(1)),
        ("stall", json!("unknown")),
    ] {
        let mut bad = idle.clone();
        bad[field] = value;
        assert_eq!(validate_reply(bad, Some("sample")), Err(Error::Unconfirmed));
    }
    for reason in ["connect_failed", "connected_idle", "no_useful_pieces"] {
        let mut sample = idle.clone();
        sample["stall"] = json!(reason);
        for peers in [0, 1] {
            sample["peers"] = json!(peers);
            assert_eq!(
                validate_reply(sample.clone(), Some("sample")).is_ok(),
                (peers == 0) == (reason == "connect_failed")
            );
        }
    }
    for reason in ["after_progress", "waiting_peers", "local_limited"] {
        let mut sample = idle.clone();
        sample["stall"] = json!(reason);
        sample["verified"] = json!(8 << 20);
        assert!(validate_reply(sample.clone(), Some("sample")).is_ok());
        sample["done"] = json!(true);
        assert_eq!(
            validate_reply(sample.clone(), Some("sample")),
            Err(Error::Unconfirmed)
        );
        sample["done"] = json!(false);
        sample["peers"] = json!(1);
        assert_eq!(
            validate_reply(sample, Some("sample")).is_ok(),
            reason == "after_progress"
        );
    }
    for bad in [
        json!({"error":true}),
        json!({"peers":0}),
        json!({"error":"invalid","peers":0}),
    ] {
        assert_eq!(validate_reply(bad, Some("pause")), Err(Error::Unconfirmed));
    }
    assert_eq!(
        validate_reply(json!({"error":"invalid"}), None),
        Err(Error::Invalid)
    );
}

impl Drop for Worker {
    fn drop(&mut self) {
        if !self.retired {
            self.abort();
        }
    }
}

fn route(discovery: Discovery) -> Result<Value> {
    match discovery {
        Discovery::LabSeed => Ok(json!("seed")),
        Discovery::TrackerWithPex(index) => Ok(json!({"pex":index})),
        Discovery::PrivatePair(i, j) => Ok(json!({"private":[i,j]})),
        Discovery::Tracker(index) => Ok(json!(index)),
        Discovery::TrackerTiers => Ok(json!("tiers")),
        Discovery::DhtWithTracker(index) => Ok(json!({"fallback": index})),
        Discovery::Public {
            dht: true,
            pex: false,
        } => Ok(json!("dht")),
        _ => Err(Error::Blocked),
    }
}

struct Pending {
    local: Option<(Vec<u8>, Limits)>,
    reservable: bool,
    resolved_by: Option<Discovery>,
    magnet: Option<[u8; 32]>,
    manifest: Manifest,
    digest: [u8; 32],
    worker: Worker,
}

/// Opaque approval target. Reopening the same URI gets a different allocation.
pub struct MagnetSource(Rc<str>);

fn magnet_digest(resolved_by: Option<Discovery>, source: &[u8]) -> Option<[u8; 32]> {
    resolved_by.map(|_| Sha256::digest(source).into())
}

#[derive(PartialEq, Eq)]
struct UploadScope {
    digest: [u8; 32],
    // Reconstructed metadata omits the original magnet's tracker list and topic form.
    magnet: Option<[u8; 32]>,
    root: PathBuf,
    discovery: Discovery,
    rate: u64,
}

struct Epoch {
    number: u64,
    // None until the worker has drained, exited and released its storage lock.
    released: Rc<Cell<Option<u64>>>,
    scope: Option<UploadScope>,
    staging_id: String,
}

impl Epoch {
    fn carry(&self, scope: &UploadScope) -> Result<Value> {
        if self.scope.as_ref() != Some(scope) {
            return Err(Error::Unsupported);
        }
        Ok(json!([
            self.released.get().ok_or(Error::Blocked)?,
            self.staging_id
        ]))
    }
}

fn upload_carry(
    epochs: &HashMap<u64, Epoch>,
    task: u64,
    scope: Option<&UploadScope>,
    path: &Path,
) -> Result<Value> {
    if let Some(previous) = epochs.get(&task) {
        previous.carry(scope.ok_or(Error::Unsupported)?)
    } else if path.try_exists().map_err(|_| Error::Storage)? {
        Err(Error::Unsupported)
    } else {
        Ok(Value::Null)
    }
}

#[test]
fn restrict_upload_continuity() {
    let identity = "a".repeat(64);
    let ack = json!({"staging_id": identity});
    assert!(validate_reply(ack, Some("prepare")).is_ok());
    for bad in [
        json!({}),
        json!({"staging_id": "z".repeat(64)}),
        json!({"staging_id": identity, "uploaded": 1}),
    ] {
        assert_eq!(
            validate_reply(bad, Some("prepare")),
            Err(Error::Unconfirmed)
        );
    }
    let magnet = |topic: &str, port: u16| {
        let uri = format!("magnet:?xt={topic}&tr=http://127.0.0.1:{port}/announce");
        magnet_digest(Some(Discovery::Tracker(0)), uri.as_bytes())
    };
    let btih = format!("urn:btih:{}", "a".repeat(40));
    let btmh = format!("urn:btmh:1220{}", "b".repeat(64));
    let scope = || UploadScope {
        digest: [3; 32],
        magnet: magnet(&btih, 19082),
        root: PathBuf::from("a"),
        discovery: Discovery::Tracker(0),
        rate: 1 << 20,
    };
    let previous = Epoch {
        number: 1,
        released: Rc::new(Cell::new(None)),
        scope: Some(scope()),
        staging_id: identity.clone(),
    };
    assert_eq!(previous.carry(&scope()), Err(Error::Blocked));
    previous.released.set(Some(16_384));
    assert_eq!(previous.carry(&scope()), Ok(json!([16_384, identity])));
    for changed in [
        UploadScope {
            magnet: magnet_digest(None, b"local"),
            ..scope()
        },
        UploadScope {
            magnet: magnet(&btih, 19083),
            ..scope()
        },
        UploadScope {
            magnet: magnet(&btmh, 19082),
            ..scope()
        },
        UploadScope {
            magnet: magnet(&format!("{btih}&xt={btmh}"), 19082),
            ..scope()
        },
        UploadScope {
            digest: [4; 32],
            ..scope()
        },
        UploadScope {
            root: PathBuf::from("b"),
            ..scope()
        },
        UploadScope {
            discovery: Discovery::Tracker(1),
            ..scope()
        },
        UploadScope {
            rate: 16_384,
            ..scope()
        },
    ] {
        assert_eq!(previous.carry(&changed), Err(Error::Unsupported));
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("payload");
    fs::write(&path, b"existing").unwrap();
    let mut tasks = HashMap::from([(1, previous)]);
    assert_eq!(
        upload_carry(&tasks, 2, Some(&scope()), &path),
        Err(Error::Unsupported)
    );
    assert_eq!(
        upload_carry(&tasks, 1, None, &path),
        Err(Error::Unsupported)
    );
    tasks.get_mut(&1).unwrap().scope = None;
    assert_eq!(
        upload_carry(&tasks, 1, Some(&scope()), &path),
        Err(Error::Unsupported)
    );
}

/// Trusted launch configuration, supplied by the lab supervisor only.
pub struct Rasterbar {
    python: PathBuf,
    script: PathBuf,
    module: PathBuf,
    waiting: RefCell<Option<std::rc::Weak<str>>>,
    pending: RefCell<Option<Pending>>,
    epochs: HashMap<u64, Epoch>,
}

fn parse<T>(value: Value, decode: impl FnOnce(Value) -> serde_json::Result<T>) -> Result<T> {
    decode(value).map_err(|_| Error::Unconfirmed)
}

fn manifest(mut report: Value) -> Result<Manifest> {
    let format = match (report["v1"].as_bool(), report["v2"].as_bool()) {
        (Some(true), Some(true)) => Format::Hybrid,
        (Some(true), Some(false)) => Format::V1,
        (Some(false), Some(true)) => Format::V2,
        _ => return Err(Error::Unconfirmed),
    };
    let files: Vec<(Vec<String>, u64)> = parse(report["files"].take(), serde_json::from_value)?;
    if files.is_empty() || files.len() > 100_000 {
        return Err(Error::Unconfirmed);
    }
    Ok(Manifest {
        id: parse(report["identity"].take(), serde_json::from_value)?,
        format,
        private: report["private"].as_bool().ok_or(Error::Unconfirmed)?,
        files: files
            .into_iter()
            .enumerate()
            .map(|(i, (components, bytes))| File {
                id: i as u32,
                components,
                bytes,
            })
            .collect(),
        trackers: parse(report["trackers"].take(), serde_json::from_value)?,
    })
}

impl Rasterbar {
    pub fn new(python: PathBuf, script: PathBuf, module: PathBuf) -> Self {
        Self {
            python,
            script,
            module,
            waiting: RefCell::new(None),
            pending: RefCell::new(None),
            epochs: HashMap::new(),
        }
    }

    pub fn admitted_digest(&self) -> Option<[u8; 32]> {
        self.pending.borrow().as_ref().map(|p| p.digest)
    }

    /// Replace the pending source, including repeated identical input. No worker
    /// starts until an explicit, current approval arrives.
    pub fn stage_magnet(&mut self, uri: &str) -> Result<MagnetSource> {
        self.discard()?;
        if !uri.starts_with("magnet:?") || uri.len() > 4096 {
            return Err(Error::Invalid);
        }
        let source = Rc::<str>::from(uri);
        *self.waiting.get_mut() = Some(Rc::downgrade(&source));
        Ok(MagnetSource(source))
    }

    pub fn approve_magnet(
        &mut self,
        source: &MagnetSource,
        limits: &Limits,
        discovery: Discovery,
        cancel: &AtomicBool,
    ) -> Result<Manifest> {
        if !self
            .waiting
            .get_mut()
            .as_ref()
            .is_some_and(|generation| generation.ptr_eq(&Rc::downgrade(&source.0)))
        {
            return Err(Error::Blocked);
        }
        if !matches!(
            discovery,
            Discovery::LabSeed
                | Discovery::Tracker(_)
                | Discovery::Public {
                    dht: true,
                    pex: false
                }
        ) {
            if cancel.load(Ordering::Acquire) {
                self.discard()?;
            }
            return Err(Error::Blocked);
        }
        // admit drains the pending generation before the first fallible I/O.
        self.admit(source.0.as_bytes(), limits, Some(cancel), Some(discovery))
    }

    fn discard(&self) -> Result<()> {
        self.waiting.borrow_mut().take();
        if let Some(mut pending) = self.pending.borrow_mut().take() {
            pending.worker.stop()?;
        }
        Ok(())
    }

    fn admit(
        &self,
        raw: &[u8],
        limits: &Limits,
        cancel: Option<&AtomicBool>,
        resolved_by: Option<Discovery>,
    ) -> Result<Manifest> {
        self.discard()?;
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(Error::Cancelled);
        }
        if raw.is_empty()
            || raw.len() > limits.metadata_bytes.min(MAX_INPUT)
            || (cancel.is_some() && raw.len() > 4096)
        {
            return Err(Error::Invalid);
        }
        let mut worker = Worker::start(self)?;
        let mut report = worker.call(
            json!({
                "route": resolved_by.map(route).transpose()?, "resolve": cancel.is_some(), "size": raw.len(),
                "limits": {"metadata_bytes": limits.metadata_bytes, "pieces": limits.pieces,
                    "files": limits.files, "path_bytes": limits.path_bytes,
                    "payload_bytes": limits.payload_bytes}
            }),
            raw,
            cancel,
        )?;
        let digest: [u8; 32] = parse(report["digest"].take(), serde_json::from_value)?;
        if cancel.is_none() && digest != <[u8; 32]>::from(Sha256::digest(raw)) {
            return Err(Error::Unconfirmed);
        }
        let reservable = report["reservable"].as_bool().ok_or(Error::Unconfirmed)?;
        #[cfg(target_os = "linux")]
        if report["storage"] != "proc-fd-1" {
            return Err(Error::Unsupported);
        }
        let manifest = manifest(report)?;
        self.pending.replace(Some(Pending {
            local: (reservable && cancel.is_none()).then(|| (raw.to_vec(), limits.clone())),
            reservable,
            resolved_by,
            magnet: magnet_digest(resolved_by, raw),
            manifest: manifest.clone(),
            digest,
            worker,
        }));
        Ok(manifest)
    }
}

impl Drop for Rasterbar {
    fn drop(&mut self) {
        let _ = self.discard();
    }
}

fn selected(manifest: &Manifest, selection: &Selection) -> Result<u64> {
    if manifest.id != selection.manifest || selection.files.is_empty() {
        return Err(Error::Invalid);
    }
    let mut ids = HashSet::new();
    selection.files.iter().try_fold(0u64, |sum, &id| {
        let file = manifest.files.get(id as usize).ok_or(Error::Invalid)?;
        if !ids.insert(id) || file.id != id {
            return Err(Error::Invalid);
        }
        sum.checked_add(file.bytes).ok_or(Error::Invalid)
    })
}

impl BtBackend for Rasterbar {
    fn capabilities(&self) -> Capabilities {
        let formats = vec![Format::V1, Format::V2, Format::Hybrid];
        Capabilities {
            build: BUILD.into(),
            features: vec![
                "explicit-lab-seed".into(),
                "process-owner".into(),
                "lab-trackers".into(),
                "lab-dht".into(),
                "lab-pex".into(),
                "private-tracker-pair".into(),
                "bounded-tcp-upload".into(),
                "single-file-read-only-seed".into(),
            ],
            magnets: formats.clone(),
            metainfo: formats,
            transports: vec![Transport::Tcp, Transport::Utp, Transport::Mixed],
            private_isolation: false,
            metadata_only: true,
            selection: true,
            recheck: true,
            confined_storage: false,
            versioned_resume: false,
            independent_upload: false,
            read_only_seed: false,
        }
    }

    fn inspect(&self, torrent: &[u8], limits: &Limits) -> Result<Manifest> {
        self.admit(torrent, limits, None, None)
    }

    fn resolve(
        &mut self,
        magnet: &str,
        limits: &Limits,
        discovery: Discovery,
        cancel: &AtomicBool,
    ) -> Result<Manifest> {
        let source = self.stage_magnet(magnet)?;
        self.approve_magnet(&source, limits, discovery, cancel)
    }

    fn prepare(
        &mut self,
        manifest: &Manifest,
        selection: Selection,
        grant: Grant<'_>,
        policy: Policy,
    ) -> Result<Box<dyn Session>> {
        self.prepare_inner(manifest, selection, grant, policy, None)
    }
}

impl Rasterbar {
    /// Explicit new permission for a single-file local seed. All paths and
    /// the writable checkpoint handle come from the trusted owner.
    pub fn resume_seed(
        &mut self,
        manifest: &Manifest,
        grant: Grant<'_>,
        policy: Policy,
        published: &Path,
        checkpoint: fs::File,
    ) -> Result<Box<dyn Session>> {
        if !published.is_absolute() || published.to_str().is_none() {
            return Err(Error::Storage);
        }
        let selection = Selection {
            manifest: manifest.id,
            files: vec![0],
        };
        let mut session = self.prepare_inner(
            manifest,
            selection,
            grant,
            policy,
            Some((published, checkpoint)),
        )?;
        session.seed_read_only(published)?;
        Ok(session)
    }

    fn prepare_inner(
        &mut self,
        manifest: &Manifest,
        selection: Selection,
        grant: Grant<'_>,
        policy: Policy,
        restore: Option<(&Path, fs::File)>,
    ) -> Result<Box<dyn Session>> {
        let discovery = route(policy.discovery)?;
        let privacy = if manifest.private {
            Privacy::Private
        } else {
            Privacy::Public
        };
        let count = manifest.trackers.iter().map(Vec::len).sum::<usize>();
        policy
            .discovery
            .authorize(privacy, u32::try_from(count).map_err(|_| Error::Invalid)?)?;
        let rate = policy.upload_bytes_per_second.map(|r| r.get());
        let seed = policy.seed.limits();
        if ((manifest.private || matches!(policy.discovery, Discovery::TrackerWithPex(_)))
            && policy.transport != Transport::Tcp)
            || (seed.is_some()
                && (rate.is_none()
                    || manifest.files.len() != 1
                    || manifest.files[0].bytes > 4 << 20
                    || manifest.files[0].components.len() != 1))
            || rate.is_some_and(|n| {
                !(16_384..=1_048_576).contains(&n)
                    || policy.transport != Transport::Tcp
                    || manifest.private
                    || !matches!(policy.discovery, Discovery::Tracker(_))
                    || manifest.files.len() != 1
                    || grant.resume.is_some()
            })
        {
            return Err(Error::Unsupported);
        }
        let transport = match policy.transport {
            Transport::Tcp => "tcp",
            Transport::Utp => "utp",
            Transport::Mixed => "mixed",
        };
        if self
            .epochs
            .get(&grant.task)
            .is_some_and(|last| last.released.get().is_none() || grant.epoch <= last.number)
        {
            return Err(Error::Blocked);
        }
        let total = selected(manifest, &selection)?;
        let slot = self.pending.get_mut();
        if slot.as_ref().is_none_or(|p| p.manifest != *manifest) {
            return Err(Error::Invalid);
        }
        if slot
            .as_ref()
            .and_then(|p| p.resolved_by)
            .is_some_and(|d| d != policy.discovery)
        {
            return Err(Error::Blocked);
        }
        if rate.is_some() && !slot.as_ref().is_some_and(|p| p.reservable) {
            return Err(Error::Unsupported);
        }
        let lock = claim(grant.staging_root, manifest)?;
        let admitted = slot.as_ref().ok_or(Error::Invalid)?;
        let scope = rate.filter(|_| seed.is_none()).map(|rate| UploadScope {
            digest: admitted.digest,
            magnet: admitted.magnet,
            root: grant.staging_root.to_owned(),
            discovery: policy.discovery,
            rate,
        });
        let mut carry = Value::Null;
        if restore.is_some() {
            if seed.is_none() || admitted.local.is_none() || self.epochs.contains_key(&grant.task) {
                return Err(Error::Blocked);
            }
        } else if rate.is_some() {
            let path = manifest.files[0]
                .components
                .iter()
                .fold(grant.staging_root.to_owned(), |path, part| path.join(part));
            carry = upload_carry(&self.epochs, grant.task, scope.as_ref(), &path)?;
        }
        // Never import a resume blob. The candidate must check existing files from disk.
        let request = json!({
            "op":"prepare", "root":grant.staging_root, "route":discovery,
            "transport":transport, "rate":rate, "seed":seed, "carry":carry,
        });
        #[cfg(target_os = "linux")]
        let request = {
            use std::os::unix::fs::MetadataExt;
            let meta = lock.metadata().map_err(|_| Error::Storage)?;
            let mut request = request;
            request["lease"] = json!([meta.dev(), meta.ino()]);
            request
        };
        let mut prepare = request.clone();
        let mut lock = HeldLease::reserve(lock)?;
        let restoring = restore.is_some();
        if let Some((published, checkpoint)) = restore {
            let previous = grant.epoch.checked_sub(1).ok_or(Error::Blocked)?;
            let binding =
                handoff::binding(grant.task, previous, admitted.digest, &request, published);
            prepare["history"] = handoff::consume(checkpoint, binding)?;
        }
        // Once the worker sees the root, even a missing prepare reply may
        // mean it opened files. Reserve both the task and the OS lease first.
        let mut pending = slot.take().ok_or(Error::Invalid)?;
        let released = Rc::new(Cell::new(None));
        let retain_upload = scope.is_some();
        let mut epoch = self.epochs.entry(grant.task).insert_entry(Epoch {
            number: grant.epoch,
            released: released.clone(),
            scope,
            staging_id: String::new(),
        });
        lock.exposed = true;
        let ack = pending.worker.call(prepare, &[], None)?;
        if !carry.is_null() && carry[1] != ack["staging_id"] {
            return Err(Error::Unconfirmed);
        }
        epoch.get_mut().staging_id = ack["staging_id"]
            .as_str()
            .ok_or(Error::Unconfirmed)?
            .to_owned();
        let restart = pending
            .local
            .filter(|_| seed.is_some())
            .map(|(raw, limits)| Restart {
                adapter: Rasterbar::new(
                    self.python.clone(),
                    self.script.clone(),
                    self.module.clone(),
                ),
                raw,
                limits,
                request,
                task: grant.task,
                staging: grant.staging_root.to_owned(),
            });
        Ok(Box::new(Active {
            worker: RefCell::new(pending.worker),
            lock: Some(lock),
            released,
            retain_upload,
            reported_upload: Cell::new(carry[0].as_u64().unwrap_or_default()),
            epoch: grant.epoch,
            manifest: pending.manifest,
            selection,
            can_upload: rate.is_some(),
            seed: policy.seed,
            // A history prepare acknowledges only after a full offline recheck.
            checked: restoring,
            restart,
            published: None,
            suspended: None,
            total,
            running: false,
        }))
    }
}

#[cfg(target_os = "linux")]
fn lease(root: &Path) -> Result<fs::File> {
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
    if !root.is_absolute()
        || root.to_str().is_none()
        || !root.is_dir()
        || root.canonicalize().map_err(|_| Error::Storage)? != root
    {
        return Err(Error::Storage);
    }
    let lock = fs::File::from(
        openat2(
            CWD,
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(|_| Error::Storage)?,
    );
    lock.try_lock().map_err(|_| Error::Blocked)?;
    Ok(lock)
}

#[cfg(windows)]
// '#' is outside the admitted component alphabet.
const LEASE: &str = ".#ve31-lock";

#[cfg(windows)]
fn check_root(root: &Path) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    if !root.is_absolute() || root.to_str().is_none() {
        return Err(Error::Storage);
    }
    for dir in root.ancestors() {
        let info = dir.symlink_metadata().map_err(|_| Error::Storage)?;
        if !info.is_dir() || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::Storage);
        }
    }
    let full = root.canonicalize().map_err(|_| Error::Storage)?;
    let normal = full
        .to_str()
        .and_then(|s| s.strip_prefix(r"\\?\"))
        .ok_or(Error::Storage)?;
    if !matches!(normal.as_bytes().get(1..3), Some(b":\\"))
        || (full != root && root != Path::new(normal))
    {
        return Err(Error::Storage);
    }
    Ok(())
}

#[cfg(windows)]
fn lease(root: &Path) -> Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_DELETE_ON_CLOSE;
    check_root(root)?;
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(root.join(LEASE))
        .map_err(|e| {
            if matches!(e.raw_os_error(), Some(5 | 32 | 80 | 183)) {
                Error::Blocked
            } else {
                Error::Storage
            }
        })
}

#[cfg(windows)]
fn single_link(path: &Path, _: &fs::Metadata) -> bool {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::*;
    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    else {
        return false;
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the live file owns the handle and info is an aligned output buffer.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    ok != 0 && info.nNumberOfLinks == 1 && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
}

#[cfg(target_os = "linux")]
fn single_link(_: &Path, meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.nlink() == 1
}

#[cfg(any(windows, target_os = "linux"))]
fn claim(root: &Path, manifest: &Manifest) -> Result<fs::File> {
    let lock = lease(root)?;
    check_tree(root, manifest)?;
    Ok(lock)
}

#[cfg(any(windows, target_os = "linux"))]
fn check_tree(root: &Path, manifest: &Manifest) -> Result<()> {
    // Only the supervisor can create or mutate the disposable tree.
    let mut permitted = HashMap::new();
    for file in &manifest.files {
        let mut path = root.to_owned();
        for part in &file.components {
            path.push(part);
            permitted.insert(path.clone(), None);
        }
        permitted.insert(path, Some(file.bytes));
    }
    let mut dirs = vec![root.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).map_err(|_| Error::Storage)? {
            let path = entry.map_err(|_| Error::Storage)?.path();
            #[cfg(windows)]
            if path == root.join(LEASE) {
                continue;
            }
            let meta = path.symlink_metadata().map_err(|_| Error::Storage)?;
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes()
                    & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                    != 0
                {
                    return Err(Error::Storage);
                }
            }
            match permitted.get(&path) {
                Some(None) if meta.is_dir() => dirs.push(path),
                Some(Some(n))
                    if meta.is_file() && single_link(&path, &meta) && meta.len() <= *n => {}
                _ => return Err(Error::Storage),
            }
        }
    }
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux")))]
fn check_tree(_: &Path, _: &Manifest) -> Result<()> {
    Err(Error::Unsupported)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn claim(_: &Path, _: &Manifest) -> Result<fs::File> {
    Err(Error::Unsupported)
}

#[cfg(windows)]
#[test]
fn exclusive_grant_until_drop() {
    let dir = tempfile::tempdir().unwrap();
    // TEMP can use a short alias or different casing. The supervisor must
    // grant the actual new directory, without relaxing the lease checks.
    let root = dir.path().canonicalize().unwrap();
    let lock = lease(&root).unwrap();
    assert!(matches!(lease(&root), Err(Error::Blocked)));
    drop(lock);
    assert!(!root.join(LEASE).exists());
    drop(lease(&root).unwrap());
}

// Kept by one owner and never exported as an untrusted resume blob.
struct Restart {
    adapter: Rasterbar,
    raw: Vec<u8>,
    limits: Limits,
    request: Value,
    task: u64,
    staging: PathBuf,
}

impl Restart {
    fn reopen(&mut self, manifest: &Manifest, history: &Value) -> Result<Worker> {
        if self.adapter.inspect(&self.raw, &self.limits)? != *manifest {
            return Err(Error::Unconfirmed);
        }
        let mut pending = self
            .adapter
            .pending
            .get_mut()
            .take()
            .ok_or(Error::Unconfirmed)?;
        #[cfg(windows)]
        check_root(&self.staging)?;
        #[cfg(target_os = "linux")]
        if self.staging.canonicalize().map_err(|_| Error::Storage)? != self.staging {
            return Err(Error::Storage);
        }
        check_tree(&self.staging, manifest)?;
        let mut request = self.request.clone();
        request["history"] = handoff::history(history);
        pending.worker.call(request, &[], None)?;
        Ok(pending.worker)
    }
}

// The process owns the handles. Dropping the session, even together with its
// backend, cannot turn a missing acknowledgement into a successful drain.
// Bound the cost of abandoned sessions and fail closed at capacity.
static LEASES: Mutex<[Option<fs::File>; 64]> = Mutex::new([const { None }; 64]);

struct HeldLease {
    index: usize,
    exposed: bool,
}

impl HeldLease {
    fn reserve(file: fs::File) -> Result<Self> {
        let mut leases = LEASES.lock().map_err(|_| Error::Blocked)?;
        let index = leases
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Blocked)?;
        leases[index] = Some(file);
        Ok(Self {
            index,
            exposed: false,
        })
    }

    fn release(mut self) {
        self.exposed = false;
    }
}

impl Drop for HeldLease {
    fn drop(&mut self) {
        if !self.exposed {
            LEASES.lock().unwrap_or_else(|e| e.into_inner())[self.index] = None;
        }
    }
}

struct Active {
    worker: RefCell<Worker>,
    lock: Option<HeldLease>,
    released: Rc<Cell<Option<u64>>>,
    retain_upload: bool,
    reported_upload: Cell<u64>,
    epoch: u64,
    manifest: Manifest,
    selection: Selection,
    total: u64,
    can_upload: bool,
    seed: Seed,
    checked: bool,
    published: Option<PathBuf>,
    restart: Option<Restart>,
    suspended: Option<Value>,
    running: bool,
}

impl Active {
    fn paused(&self) -> Result<()> {
        if self.running || self.published.is_some() || self.lock.is_none() {
            Err(Error::Blocked)
        } else {
            Ok(())
        }
    }
}

impl Session for Active {
    fn select_paused(&mut self, selection: Selection) -> Result<()> {
        self.paused()?;
        self.total = selected(&self.manifest, &selection)?;
        self.selection = selection;
        Ok(())
    }

    fn run(&mut self, epoch: u64) -> Result<()> {
        self.paused()?;
        if epoch != self.epoch {
            return Err(Error::Blocked);
        }
        self.worker.get_mut().call(
            json!({"op":"run","identity":self.manifest.id,
            "files":self.selection.files}),
            &[],
            None,
        )?;
        self.checked = false;
        self.running = true;
        Ok(())
    }

    fn sample(&self) -> Result<Sample> {
        if self.lock.is_none() {
            return Err(Error::Blocked);
        }
        if self.published.is_some() {
            let report = match &self.suspended {
                Some(saved) => saved.clone(),
                None => self
                    .worker
                    .borrow_mut()
                    .call(json!({"op":"seed_sample"}), &[], None)?,
            };
            let state = match report["state"].as_str() {
                Some("seeding") => State::Seeding,
                Some("changed") => State::SeedStopped(Stop::Changed),
                Some("manual") if self.suspended.is_some() && self.restart.is_some() => {
                    State::Paused
                }
                Some("manual") => State::SeedStopped(Stop::Manual),
                Some("ratio") => State::SeedStopped(Stop::Ratio),
                Some("time") => State::SeedStopped(Stop::Time),
                _ => return Err(Error::Unconfirmed),
            };
            return Ok(Sample {
                state,
                verified_selected: self.total,
                uploaded: report["uploaded"].as_u64().ok_or(Error::Unconfirmed)?,
                seed_seconds: report["elapsed"].as_u64().ok_or(Error::Unconfirmed)? / 1_000_000_000,
                peers: parse(report["peers"].clone(), serde_json::from_value)?,
            });
        }
        let report = self.worker.borrow_mut().call(
            json!({"op":"sample", "files":self.selection.files}),
            &[],
            None,
        )?;
        let verified_selected = report["verified"].as_u64().ok_or(Error::Unconfirmed)?;
        let uploaded = report["uploaded"].as_u64().ok_or(Error::Unconfirmed)?;
        if verified_selected > self.total
            || (!self.can_upload && uploaded != 0)
            || uploaded < self.reported_upload.get()
        {
            return Err(Error::Unconfirmed);
        }
        self.reported_upload.set(uploaded);
        let state = match report["stall"].as_str() {
            Some("none") if !self.running => State::Paused,
            Some("none") if report["done"] == true && verified_selected == self.total => {
                State::Verified
            }
            Some("none") => State::Running,
            Some("no_candidates") if self.running => State::Stalled(Stall::NoCandidates),
            Some("connect_failed") if self.running => State::Stalled(Stall::ConnectFailed),
            Some("connected_idle") if self.running => State::Stalled(Stall::ConnectedIdle),
            Some("no_useful_pieces") if self.running => State::Stalled(Stall::NoUsefulPieces),
            Some("after_progress") if self.running => State::Stalled(Stall::AfterProgress),
            Some("waiting_peers") if self.running => State::WaitingPeers,
            Some("local_limited") if self.running => State::LocalLimited,
            _ => return Err(Error::Unconfirmed),
        };
        Ok(Sample {
            state,
            verified_selected,
            uploaded,
            seed_seconds: 0,
            peers: parse(report["peers"].clone(), serde_json::from_value)?,
        })
    }

    fn pause(&mut self) -> Result<()> {
        if self.lock.is_none() {
            return Err(Error::Blocked);
        }
        if self.published.is_some() {
            if self.suspended.is_none() {
                let worker = self.worker.get_mut();
                worker.call(json!({"op":"stop_seed"}), &[], None)?;
                if self.restart.is_some() {
                    let report = worker.call(json!({"op":"seed_sample"}), &[], None)?;
                    if report["state"] == "manual" && report["peers"] == 0 {
                        worker.stop()?;
                        self.suspended = Some(report);
                    }
                }
            }
            return Ok(());
        }
        if self.running {
            self.worker
                .get_mut()
                .call(json!({"op":"pause"}), &[], None)?;
            self.running = false;
        }
        Ok(())
    }

    fn checkpoint(&mut self) -> Result<Option<Resume>> {
        self.paused()?;
        Ok(None)
    }

    fn recheck_with_progress(
        &mut self,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        self.paused()?;
        self.checked = false;
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        let total = self.manifest.files.iter().try_fold(0_u64, |sum, file| {
            sum.checked_add(file.bytes).ok_or(Error::Invalid)
        })?;
        let worker = self.worker.get_mut();
        let mut op = "recheck";
        let mut last = 0;
        loop {
            let response = worker.call(json!({"op":op}), &[], Some(cancel))?;
            let Some(read) = response["read"].as_u64() else {
                if total >> 20 != last >> 20 {
                    return Err(Error::Unconfirmed);
                }
                if cancel.load(Ordering::Acquire) {
                    return Err(Error::Cancelled);
                }
                self.checked = true;
                return Ok(());
            };
            if read > total || read >> 20 != (last >> 20) + 1 || read % (1 << 20) >= 16_384 {
                worker.call(json!({"op":"check_abort"}), &[], None)?;
                return Err(Error::Unconfirmed);
            }
            last = read;
            progress(read);
            if cancel.load(Ordering::Acquire) {
                worker.call(json!({"op":"check_abort"}), &[], None)?;
                return Err(Error::Cancelled);
            }
            op = "check_next";
        }
    }

    fn seed_policy(&self) -> Seed {
        self.seed
    }

    fn seed_read_only(&mut self, published_root: &Path) -> Result<()> {
        if self.suspended.is_some() {
            if self.lock.is_none() || self.published.as_deref() != Some(published_root) {
                return Err(Error::Blocked);
            }
            let restart = self.restart.as_mut().ok_or(Error::Blocked)?;
            // From here a failed reopen must not let shutdown rely on the
            // previous worker's successful exit.
            let history = self.suspended.take().ok_or(Error::Blocked)?;
            let worker = restart.reopen(&self.manifest, &history)?;
            *self.worker.get_mut() = worker;
        } else {
            self.paused()?;
        }
        if self.seed == Seed::Off {
            return Err(Error::Unsupported);
        }
        if !self.checked || !published_root.is_absolute() || published_root.to_str().is_none() {
            return Err(Error::Blocked);
        }
        self.worker
            .get_mut()
            .call(json!({"op":"seed","published":published_root}), &[], None)?;
        self.published = Some(published_root.to_owned());
        Ok(())
    }

    fn handoff_seed(&mut self, checkpoint: fs::File) -> Result<()> {
        if self.lock.is_none() {
            return Err(Error::Blocked);
        }
        let report = self.suspended.as_ref().ok_or(Error::Blocked)?;
        let published = self.published.as_deref().ok_or(Error::Blocked)?;
        // Even a failed sync can leave a readable record. Never let this
        // owner advance the counters again once it has attempted a handoff.
        let restart = self.restart.take().ok_or(Error::Blocked)?;
        let binding = handoff::binding(
            restart.task,
            self.epoch,
            Sha256::digest(&restart.raw).into(),
            &restart.request,
            published,
        );
        handoff::write(checkpoint, binding, report)?;
        self.shutdown()
    }

    fn stop_seed(&mut self) -> Result<()> {
        if self.lock.is_none() || self.published.is_none() {
            return Err(Error::Blocked);
        }
        self.restart = None;
        if self.suspended.is_none() {
            self.worker
                .get_mut()
                .call(json!({"op":"stop_seed"}), &[], None)?;
        }
        Ok(())
    }

    fn shutdown(&mut self) -> Result<()> {
        if self.lock.is_some() {
            let mut uploaded = 0;
            if self.suspended.is_none() {
                self.restart = None;
                self.pause()?;
                if self.retain_upload {
                    let sample = self.sample()?;
                    if !matches!(sample.state, State::Paused) || sample.peers != 0 {
                        return Err(Error::Unconfirmed);
                    }
                    uploaded = sample.uploaded;
                }
                self.worker.get_mut().stop()?;
            }
            self.lock.take().ok_or(Error::Unconfirmed)?.release();
            self.released.set(Some(uploaded));
        }
        Ok(())
    }
}
