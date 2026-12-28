use clap::{CommandFactory, Parser, ValueEnum};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, IsTerminal, Write},
    path::PathBuf,
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use voodoo_engine::{Config, Conflict, Engine, Error, Shutdown, http::*, validate_name};
use zeroize::Zeroizing;

static STOP: AtomicBool = AtomicBool::new(false);
fn stopped() -> bool {
    STOP.load(Ordering::Relaxed)
}

#[derive(Default, Copy, Clone, PartialEq, ValueEnum, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Collision {
    #[default]
    KeepBoth,
    Ask,
}

#[derive(Parser, Default)]
#[command(
    name = "voodoo",
    disable_help_flag = true,
    disable_version_flag = true,
    about = "Download one HTTP(S) file, list transfers or resume a verified prefix.",
    after_help = "Examples:\n  voodoo https://example.org/archive.zip -d .\n  voodoo --http --checksum <SHA256>\n  voodoo list\n  voodoo resume 1 --http\n  voodoo batch --json\n  voodoo --help http\n  voodoo --help torrent\n  voodoo --version"
)]
struct Options {
    /// Public URL without a query, list, resume, retry, restart, redownload or batch
    command: Option<String>,
    /// Task ID for resume, retry, restart (new partial file) or redownload (new ID)
    id: Option<u64>,
    /// Read a private URL from standard input without echo
    #[arg(long)]
    http: bool,
    /// Existing output directory
    #[arg(short, long)]
    dir: Option<PathBuf>,
    /// Portable output name or stem
    #[arg(short, long)]
    out: Option<String>,
    /// Private profile directory (default .voodoo in this directory)
    #[arg(long)]
    profile: Option<PathBuf>,
    /// Expected SHA-256 as 64 hex digits
    #[arg(long)]
    checksum: Option<String>,
    #[arg(long, value_enum)]
    conflict: Option<Collision>,
    /// Maximum automatic retries on transient failures (0 to 4)
    #[arg(long,value_parser=clap::value_parser!(u8).range(0..=4))]
    retries: Option<u8>,
    /// Allow a slow tail to be divided after a faster peer finishes
    #[arg(long)]
    adaptive: bool,
    /// Upper bound per transfer (1 to 16, default 1)
    #[arg(short='x',long,value_parser=clap::value_parser!(u32).range(1..=16))]
    connections: Option<u32>,
    /// Upper bound on concurrent jobs (sequential in this version)
    #[arg(short='j',long,value_parser=clap::value_parser!(u32).range(1..))]
    jobs: Option<u32>,
    /// Maximum body bytes per second
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
    limit_rate: Option<u64>,
    /// Restrict requests to 127.0.0.1 on this exact test port
    #[arg(long,value_parser=clap::value_parser!(u16).range(1..))]
    loopback: Option<u16>,
    /// Include completed write offsets before synchronization in the JSON stream
    #[arg(long, requires = "json")]
    trace_writes: bool,
    /// Emit newline-delimited JSON
    #[arg(long)]
    json: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    command: String,
    url: Option<String>,
    id: Option<u64>,
    dir: Option<PathBuf>,
    out: Option<String>,
    checksum: Option<String>,
    conflict: Option<Collision>,
    limit_rate: Option<u64>,
}

type Fail = (u8, &'static str);
const INVALID: Fail = (2, "InvalidInput");
const UNSUPPORTED: Fail = (2, "Unsupported");
const INTERRUPT: Fail = (130, "Interrupted");
type Result<T> = std::result::Result<T, Fail>;

fn engine_error(e: Error) -> Fail {
    match e {
        Error::ProfileLocked | Error::SharingViolation => (4, "ProfileLocked"),
        Error::HashMismatch => (3, "HashMismatch"),
        Error::Identity | Error::RecoveryConflict | Error::CorruptStore | Error::SchemaTooNew => {
            (5, "RecoveryFailed")
        }
        Error::ExistingTarget => (3, "Conflict"),
        Error::Denied => (3, "NameDecisionRequired"),
        Error::UnsafePath | Error::InvalidInput => INVALID,
        _ => (3, "Incomplete"),
    }
}

fn failure(e: Failure) -> Fail {
    match e {
        Failure::Engine(e) => engine_error(e),
        Failure::Interrupted => INTERRUPT,
        Failure::NeedsSource => (2, "NeedsSource"),
        Failure::ResponseBudget => (3, "ResponseBudget"),
        Failure::RestartRequired => (3, "RestartRequired"),
        Failure::Transport(e) => match e {
            TransportError::InvalidUrl | TransportError::Credentials => INVALID,
            TransportError::Unsupported => UNSUPPORTED,
            TransportError::DeniedAddress => (3, "DeniedAddress"),
            TransportError::Tls => (3, "Tls"),
            TransportError::Downgrade => (3, "Downgrade"),
            TransportError::Timeout => (3, "Timeout"),
            TransportError::Cooling(_) => (3, "OriginCooling"),
            TransportError::RangeIgnored => (3, "RangeIgnored"),
            TransportError::Unsatisfied(_) => (3, "RangeUnsatisfied"),
            TransportError::Unavailable(_) => (3, "SourceUnavailable"),
            TransportError::Changed => (3, "RepresentationChanged"),
            TransportError::Protocol => (3, "Protocol"),
            _ => (3, "Transport"),
        },
    }
}

fn checksum(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(INVALID);
    }
    let mut digest = [0; 32];
    for (i, b) in digest.iter_mut().enumerate() {
        *b = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| INVALID)?;
    }
    Ok(digest)
}

fn line(reader: &mut impl BufRead) -> Result<Option<Zeroizing<String>>> {
    let mut s = Zeroizing::new(String::new());
    let n = std::io::Read::take(reader, 65538)
        .read_line(&mut s)
        .map_err(|_| INVALID)?;
    if n == 0 {
        return Ok(None);
    }
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
    if s.len() > 65536 {
        return Err(INVALID);
    }
    Ok(Some(s))
}
fn input() -> Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        Ok(Zeroizing::new(
            rpassword::prompt_password("HTTP(S) URL (memory only): ").map_err(|_| INVALID)?,
        ))
    } else {
        line(&mut io::stdin().lock())?.ok_or(INVALID)
    }
}

fn emit(value: &Value) -> Result<()> {
    writeln!(io::stdout().lock(), "{value}").map_err(|_| (3, "OutputFailed"))
}

fn execute(engine: &mut Engine, opts: &Options, source: &str) -> Result<()> {
    if opts.command.as_deref() == Some("list") {
        let tasks = engine.http_list().map_err(engine_error)?;
        return emit(&json!({"event":"snapshot","tasks":tasks}));
    }
    let dir = std::env::current_dir().map_err(|_| INVALID)?.join(
        opts.dir
            .as_deref()
            .unwrap_or_else(|| std::path::Path::new(".")),
    );
    let mut client = match opts.loopback {
        None => Client::public(),
        Some(port) => Client::loopback(port).map_err(|_| INVALID)?,
    }
    .with_cancel(stopped);
    let request = Download {
        source,
        directory: &dir,
        stem: opts.out.as_deref(),
        expected: opts.checksum.as_deref().map(checksum).transpose()?,
        conflict: match opts.conflict.unwrap_or_default() {
            Collision::Ask => Conflict::Ask,
            Collision::KeepBoth => Conflict::KeepBoth,
        },
        resume: opts.id,
        private: opts.http,
        bytes_per_second: opts.limit_rate,
    };
    let action = match opts.command.as_deref() {
        Some("restart") => Action::RestartFromZero,
        Some("redownload") => Action::Redownload,
        Some("retry") => Action::Retry,
        _ => Action::Resume,
    };
    let result = engine.transfer_http(
        &mut client,
        request,
        Policy {
            action,
            retries: opts.retries.unwrap_or(4),
            connections: opts.connections.unwrap_or(1) as u8,
            adaptive: opts.adaptive,
            on_write: if opts.trace_writes {
                Some(|e| {
                    let _ = emit(&json!({"event":"written","write":e}));
                })
            } else {
                None
            },
        },
        stopped,
    );
    if let Err(Failure::Transport(TransportError::Cooling(until))) = &result {
        if opts.json {
            emit(&json!({"event":"waiting","retry_after_unix_ms":until}))?;
        } else {
            eprintln!("Earliest retry at Unix time {until} ms.");
        }
    }
    if matches!(result, Err(Failure::Engine(Error::ExistingTarget))) {
        let id = opts
            .id
            .filter(|_| action != Action::Redownload)
            .or_else(|| engine.http_list().ok()?.last().map(|t| t.id));
        if opts.json {
            emit(&json!({"event":"blocked","id":id,"reason":"Conflict"}))?;
        } else if let Some(id) = id {
            eprintln!("Name conflict for task {id}. Resume with another output name.");
        }
    }
    let status = result.map_err(failure)?;
    if status.phase == voodoo_engine::Phase::Paused {
        return if opts.json {
            emit(&json!({"event":"paused","task":status}))
        } else {
            writeln!(
                io::stdout().lock(),
                "Task {} paused by the profile.",
                status.id
            )
            .map_err(|_| (3, "OutputFailed"))
        };
    }
    if opts.json {
        emit(&json!({"event":"completed","task":status}))
    } else {
        writeln!(
            io::stdout().lock(),
            "Saved {} ({} bytes, {})",
            status.name.as_deref().unwrap_or("download"),
            status.bytes,
            if status.verified {
                "verified SHA-256"
            } else {
                "no external checksum"
            }
        )
        .map_err(|_| (3, "OutputFailed"))
    }
}

fn batch(engine: &mut Engine, port: Option<u16>) -> Result<()> {
    // A caller can keep stdin open indefinitely. The reader owns no engine state.
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        loop {
            let value = line(&mut stdin);
            let end = !matches!(value, Ok(Some(_)));
            if tx.send(value).is_err() || end {
                break;
            }
        }
    });
    let mut worst = 0;
    loop {
        if stopped() {
            return Err(INTERRUPT);
        }
        let text = match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Ok(Some(s))) => s,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => return Err(e),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Err(INVALID),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
        };
        let mut cmd = || -> Result<()> {
            let b: Batch = serde_json::from_str(&text).map_err(|_| INVALID)?;
            let source = Zeroizing::new(b.url.unwrap_or_default());
            match b.command.as_str() {
                "list"
                    if b.id.is_none()
                        && source.is_empty()
                        && b.out.is_none()
                        && b.dir.is_none()
                        && b.checksum.is_none()
                        && b.limit_rate.is_none()
                        && b.conflict.is_none() => {}
                "get" if b.id.is_none() && !source.is_empty() => {}
                "resume" | "restart" | "retry" | "redownload"
                    if b.id.is_some_and(|id| id != 0) && !source.is_empty() => {}
                _ => return Err(INVALID),
            }
            let opts = Options {
                command: Some(b.command),
                id: b.id,
                dir: b.dir,
                out: b.out,
                checksum: b.checksum,
                conflict: b.conflict,
                limit_rate: b.limit_rate,
                loopback: port,
                http: true,
                json: true,
                ..Default::default()
            };
            execute(engine, &opts, &source)
        };
        if let Err((code, reason)) = cmd() {
            if code == 130 {
                return Err(INTERRUPT);
            }
            emit(&json!({"event":"error","code":code,"reason":reason}))?;
            worst = worst.max(code);
        }
    }
    if stopped() {
        return Err(INTERRUPT);
    }
    if worst == 0 {
        Ok(())
    } else {
        Err((worst, "BatchIncomplete"))
    }
}

fn run(args: Vec<String>) -> Result<()> {
    match args.as_slice() {
        [] => {
            Options::command().print_help().map_err(|_| INVALID)?;
            return Ok(());
        }
        [h] if h == "-h" || h == "--help" => {
            Options::command().print_long_help().map_err(|_| INVALID)?;
            return Ok(());
        }
        [v] if v == "--version" || v == "-V" => {
            println!(
                "voodoo {} {}-{} HTTP HTTPS SHA-256",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            return Ok(());
        }
        [h, topic] if h == "--help" => {
            match topic.as_str() {
                "http" => {
                    println!(
                        "Use --http for private URLs. Resume requires the URL again. Public URLs in arguments are visible to other processes."
                    );
                    Options::command().print_long_help().map_err(|_| INVALID)?;
                }
                "torrent" => println!(
                    "Unsupported: BitTorrent and magnet transfers are unavailable in this version."
                ),
                _ => return Err(INVALID),
            }
            return Ok(());
        }
        _ => {}
    }
    if args.iter().any(|a| {
        matches!(
            a.as_str(),
            "--torrent" | "--magnet" | "--ftp" | "--sftp" | "--hls" | "--dash"
        )
    }) {
        return Err(UNSUPPORTED);
    }
    let mut opts = Options::try_parse_from(std::iter::once("voodoo".to_owned()).chain(args))
        .map_err(|_| INVALID)?;
    let command = opts.command.as_deref();
    let source = match command {
        Some("list" | "batch")
            if opts.http
                || opts.id.is_some()
                || opts.out.is_some()
                || opts.dir.is_some()
                || opts.checksum.is_some()
                || opts.limit_rate.is_some()
                || opts.conflict.is_some()
                || opts.connections.is_some()
                || opts.jobs.is_some()
                || opts.retries.is_some()
                || opts.trace_writes
                || opts.adaptive =>
        {
            return Err(INVALID);
        }
        Some("list" | "batch") => Zeroizing::new(String::new()),
        Some("resume" | "retry" | "restart" | "redownload")
            if opts.id.is_some_and(|id| id != 0) =>
        {
            opts.http = true;
            input().map_err(|_| (2, "NeedsSource"))?
        }
        None if opts.http && opts.id.is_none() => input()?,
        Some(value) if !opts.http && opts.id.is_none() => {
            if value.ends_with(".torrent") {
                return Err(UNSUPPORTED);
            }
            if value.contains('?') {
                return Err(INVALID);
            }
            Zeroizing::new(value.to_owned())
        }
        _ => return Err(INVALID),
    };
    if !matches!(command, Some("list" | "batch")) {
        Client::validate(&source).map_err(|e| failure(Failure::Transport(e)))?;
        if let Some(name) = &opts.out {
            validate_name(name).map_err(engine_error)?
        }
        if let Some(s) = &opts.checksum {
            checksum(s)?;
        }
    }
    let path = std::env::current_dir().map_err(|_| INVALID)?.join(
        opts.profile
            .as_deref()
            .unwrap_or_else(|| std::path::Path::new(".voodoo")),
    );
    ctrlc::set_handler(|| STOP.store(true, Ordering::Relaxed)).map_err(|_| (5, "SignalHandler"))?;
    let mut engine = Engine::http_open(&path, Config::default()).map_err(|e| match e {
        Error::ProfileLocked | Error::SharingViolation => (4, "ProfileLocked"),
        _ => (5, "RecoveryFailed"),
    })?;
    let res = if command == Some("batch") {
        batch(&mut engine, opts.loopback)
    } else {
        execute(&mut engine, &opts, &source)
    };
    if !matches!(engine.shutdown(Duration::from_secs(10)), Shutdown::Clean) {
        return Err((5, "IncompleteShutdown"));
    }
    res
}
fn main() -> ExitCode {
    let args: Option<Vec<_>> = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string().ok())
        .collect();
    let Some(args) = args else {
        return ExitCode::from(2);
    };
    let machine = args.iter().any(|a| a == "--json" || a == "batch");
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, reason)) => {
            if machine {
                let _ = emit(&json!({"event":"error","code":code,"reason":reason}));
            } else {
                eprintln!("voodoo: {reason}. See voodoo --help.");
            }
            ExitCode::from(code)
        }
    }
}
