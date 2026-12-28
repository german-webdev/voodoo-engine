//! Single-use HTTP/1.1 connections. No ambient proxies, automatic redirects or retries.
mod direct;
mod policy;
mod transfer;
use direct::{Deadline, Direct};
pub use transfer::{Hints, MAX_BODY, Segment, Span};
#[cfg(test)]
mod tests;
use policy::{Policy, name, parse};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};
use std::{
    collections::HashSet,
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::AtomicBool},
};
use url::{Position, Url};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Error {
    InvalidUrl,
    Unsupported,
    DeniedAddress,
    Dns,
    Timeout,
    Connection,
    Tls,
    Protocol,
    Downgrade,
    RedirectLoop,
    RedirectLimit,
    Credentials,
    Changed,
    Unavailable(u16),
    RangeIgnored,
    Unsatisfied(Option<u64>),
    Temporary(Option<u64>),
    Cooling(u64),
    Truncated,
    Sink,
    Limit,
    Canceled,
}
pub type Result<T> = std::result::Result<T, Error>;
pub(crate) trait Wire: Read + Write {}
impl<T: Read + Write> Wire for T {}
type Stream = Box<dyn Wire>;

trait Network {
    fn lookup(&mut self, host: &str, port: u16) -> Result<Vec<IpAddr>>;
    fn connect(&mut self, address: SocketAddr, deadline: Deadline) -> Result<Stream>;
}

// Keep the provider local to the client (no change to the host's process defaults).
// ring supports conventional TLS 1.2/1.3, without hybrid post-quantum key exchange.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// One request in flight per client. Dropping a response closes its connection.
pub struct Client {
    policy: Policy,
    network: Box<dyn Network>,
    cancel: fn() -> bool,
    group: Option<Arc<AtomicBool>>,
    roots: RootCertStore,
}

#[derive(Default)]
pub struct Request<'a> {
    #[cfg(test)]
    authorization: Option<&'a str>,
    pub range: Option<u64>,
    pub if_range: Option<&'a str>,
}

pub struct Response<'a> {
    pub status: u16,
    headers: Vec<(String, Vec<u8>)>,
    body: BufReader<Stream>,
    url: Url,
    _exclusive: std::marker::PhantomData<&'a mut Client>,
}

impl Response<'_> {
    pub fn header(&self, key: &str) -> Result<Option<&[u8]>> {
        let mut values = self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(key));
        let v = values.next().map(|(_, v)| v.as_slice());
        if values.next().is_some() {
            return Err(Error::Protocol);
        }
        Ok(v)
    }
    /// The caller must enforce framing. The stream never contains a second request.
    pub fn stream(&mut self) -> &mut impl BufRead {
        &mut self.body
    }
}

fn transport_error(err: std::io::Error, fallback: Error) -> Error {
    if err.get_ref().is_some_and(|e| e.is::<direct::Canceled>()) {
        return Error::Canceled;
    }
    match err.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Error::Timeout,
        _ => fallback,
    }
}

fn read_head(stream: Stream, url: Url) -> Result<Response<'static>> {
    let mut body = BufReader::new(stream);
    let mut head = Zeroizing::new(Vec::new());
    let mut limited = body.by_ref().take(65537);
    loop {
        if limited
            .read_until(b'\n', &mut head)
            .map_err(|e| transport_error(e, Error::Connection))?
            == 0
            || head.len() > 65536
            || !head.ends_with(b"\r\n")
        {
            return Err(Error::Protocol);
        }
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let mut slots = [httparse::EMPTY_HEADER; 96];
    let mut msg = httparse::Response::new(&mut slots);
    if !msg.parse(&head).map_err(|_| Error::Protocol)?.is_complete() {
        return Err(Error::Protocol);
    }
    let status = msg.code.ok_or(Error::Protocol)?;
    let headers = msg
        .headers
        .iter()
        .map(|h| (h.name.to_ascii_lowercase(), h.value.to_vec()))
        .collect();
    Ok(Response {
        status,
        headers,
        body,
        url,
        _exclusive: std::marker::PhantomData,
    })
}

fn valid(value: &str) -> bool {
    !value.is_empty() && value.len() <= 8192 && value.bytes().all(|c| matches!(c, 32..=126))
}

impl Client {
    pub fn validate(source: &str) -> Result<()> {
        parse(source, None).map(drop)
    }
    pub fn origin(input: &str) -> Result<String> {
        Ok(parse(input, None)?.origin().ascii_serialization())
    }

    /// Construct single-use workers with the caller's exact address policy, trust
    /// roots and cancellation signal. No socket or TLS state crosses threads.
    pub fn worker_factory(
        &self,
        group: Arc<AtomicBool>,
    ) -> impl Fn() -> Client + Send + Sync + use<> {
        let policy = self.policy;
        let cancel = self.cancel;
        let roots = self.roots.clone();
        move || Client {
            policy,
            cancel,
            group: Some(group.clone()),
            network: Box::new(Direct),
            roots: roots.clone(),
        }
    }
    pub fn public() -> Self {
        Self {
            policy: Policy::Public,
            network: Box::new(Direct),
            cancel: || false,
            group: None,
            roots: RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
    }

    /// Explicit local origin. Only the numeric IPv4 loopback on this one port is eligible.
    pub fn loopback(port: u16) -> Result<Self> {
        if port == 0 {
            return Err(Error::DeniedAddress);
        }
        Ok(Self {
            policy: Policy::Loopback(port),
            ..Self::public()
        })
    }

    pub fn with_cancel(mut self, check: fn() -> bool) -> Self {
        self.cancel = check;
        self
    }
    pub fn get(&mut self, input: &str, request: Request<'_>) -> Result<Response<'_>> {
        self.get_until(input, request, &|| false)
    }
    fn get_until(
        &mut self,
        input: &str,
        request: Request<'_>,
        stop: &dyn Fn() -> bool,
    ) -> Result<Response<'_>> {
        self.get_bounded(input, request, None, stop, &mut |_| Ok(()))
    }

    fn get_bounded(
        &mut self,
        input: &str,
        mut request: Request<'_>,
        end: Option<u64>,
        stop: &dyn Fn() -> bool,
        origin: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<Response<'static>> {
        let mut url = parse(input, None)?;
        #[cfg(test)]
        if request
            .authorization
            .is_some_and(|v| !valid(v) || url.scheme() != "https")
        {
            return Err(Error::Credentials);
        }
        if request
            .if_range
            .is_some_and(|v| !valid(v) || request.range.is_none())
        {
            return Err(Error::Credentials);
        }
        let mut visited = HashSet::new();
        loop {
            if !visited.insert(url.clone()) {
                return Err(Error::RedirectLoop);
            }
            if visited.len() > 6 {
                return Err(Error::RedirectLimit);
            }
            if stop() || (self.cancel)() {
                return Err(Error::Canceled);
            }
            origin(&url.origin().ascii_serialization())?;
            let dest = self
                .policy
                .approve(&url, |h, p| self.network.lookup(h, p))?;
            let tls_name = ServerName::try_from(name(&url)?).map_err(|_| Error::InvalidUrl)?;
            if stop() || (self.cancel)() {
                return Err(Error::Canceled);
            }
            let deadline = Deadline::new(self.cancel, self.group.clone());
            let tcp = self.network.connect(dest, deadline.clone())?;
            if stop() || (self.cancel)() {
                return Err(Error::Canceled);
            }
            let mut io: Stream = if url.scheme() == "https" {
                let mut tls = ClientConfig::builder_with_provider(provider())
                    .with_safe_default_protocol_versions()
                    .map_err(|_| Error::Tls)?
                    .with_root_certificates(self.roots.clone())
                    .with_no_client_auth();
                tls.alpn_protocols = vec![b"http/1.1".to_vec()];
                let mut stream = StreamOwned::new(
                    ClientConnection::new(Arc::new(tls), tls_name).map_err(|_| Error::Tls)?,
                    tcp,
                );
                stream
                    .conn
                    .complete_io(&mut stream.sock)
                    .map_err(|e| transport_error(e, Error::Tls))?;
                Box::new(stream)
            } else {
                tcp
            };
            let mut head = Zeroizing::new(Vec::new());
            write!(
                &mut *head,
                "GET {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
                &url[Position::BeforePath..Position::AfterQuery],
                &url[Position::BeforeHost..Position::AfterPort]
            )
            .map_err(|_| Error::Protocol)?;
            #[cfg(test)]
            if let Some(v) = request.authorization {
                write!(&mut *head, "Authorization: {v}\r\n").map_err(|_| Error::Protocol)?;
            }
            if let Some(offset) = request.range {
                write!(
                    &mut *head,
                    "Range: bytes={offset}-{}\r\n",
                    end.map(|x| (x - 1).to_string()).unwrap_or_default()
                )
                .map_err(|_| Error::Protocol)?;
            }
            if let Some(v) = request.if_range {
                write!(&mut *head, "If-Range: {v}\r\n").map_err(|_| Error::Protocol)?;
            }
            head.extend_from_slice(b"\r\n");
            io.write_all(&head)
                .and_then(|_| io.flush())
                .map_err(|e| transport_error(e, Error::Connection))?;
            let response = read_head(io, url)?;
            deadline.headers_complete();
            if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            // A bounded continuation is tied to this exact URI. Do not send
            // another GET (or lose its cooldown) on an unrelated origin.
            if end.is_some() {
                return Err(Error::Changed);
            }
            let location = response.header("Location")?.ok_or(Error::Protocol)?;
            url = parse(
                std::str::from_utf8(location).map_err(|_| Error::InvalidUrl)?,
                Some(&response.url),
            )?;
            #[cfg(test)]
            if url.origin() != response.url.origin() {
                request.authorization = None;
            }
            request.range = None;
            request.if_range = None;
        }
    }
}
