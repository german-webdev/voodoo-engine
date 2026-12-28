#[cfg(target_os = "linux")]
mod sockets;
use super::*;
use rcgen::{CertificateParams, KeyPair, date_time_ymd};
use rustls::{ServerConfig, ServerConnection, pki_types::PrivatePkcs8KeyDer};
use std::{
    cell::RefCell,
    collections::VecDeque,
    io::{self, Cursor},
    rc::Rc,
    sync::Arc,
};

fn certificates(host: &str, expired: bool) -> (RootCertStore, Arc<ServerConfig>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![host.to_owned()]).unwrap();
    if expired {
        params.not_after = date_time_ymd(2004, 1, 1);
    }
    let cert = params.self_signed(&key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let server = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    (roots, Arc::new(server))
}

#[derive(Default)]
struct Trace {
    lookups: Vec<String>,
    peers: Vec<SocketAddr>,
    requests: Vec<String>,
    protocols: Vec<Option<Vec<u8>>>,
}
type Log = Rc<RefCell<Trace>>;

// The only connector in this lab is a pair of in-memory streams. DNS data
// and the independently recorded address of every dial are separate.
struct Lab {
    trace: Log,
    answers: VecDeque<Vec<IpAddr>>,
    replies: VecDeque<String>,
    tls: Option<Arc<ServerConfig>>,
}
struct Peer {
    trace: Log,
    tls: Option<ServerConnection>,
    pending: VecDeque<u8>,
    request: Vec<u8>,
    reply: String,
}
impl Network for Lab {
    fn lookup(&mut self, host: &str, _port: u16) -> Result<Vec<IpAddr>> {
        self.trace.borrow_mut().lookups.push(host.to_owned());
        self.answers.pop_front().ok_or(Error::Dns)
    }
    fn connect(&mut self, peer: SocketAddr, _: Deadline) -> Result<Stream> {
        self.trace.borrow_mut().peers.push(peer);
        Ok(Box::new(Peer {
            trace: self.trace.clone(),
            tls: self
                .tls
                .clone()
                .map(|cfg| ServerConnection::new(cfg).unwrap()),
            pending: VecDeque::new(),
            request: vec![],
            reply: self.replies.pop_front().ok_or(Error::Connection)?,
        }))
    }
}
impl Write for Peer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(tls) = self.tls.as_mut() {
            let mut input = Cursor::new(bytes);
            while input.position() < bytes.len() as u64 {
                tls.read_tls(&mut input)?;
                let n = tls
                    .process_new_packets()
                    .map_err(io::Error::other)?
                    .plaintext_bytes_to_read();
                tls.reader().take(n as u64).read_to_end(&mut self.request)?;
            }
        } else {
            self.request.extend(bytes);
        }
        if self.request.ends_with(b"\r\n\r\n") {
            self.trace
                .borrow_mut()
                .requests
                .push(String::from_utf8(std::mem::take(&mut self.request)).unwrap());
            if let Some(tls) = self.tls.as_mut() {
                self.trace
                    .borrow_mut()
                    .protocols
                    .push(tls.alpn_protocol().map(Vec::from));
                tls.writer().write_all(self.reply.as_bytes())?;
            } else {
                self.pending.extend(self.reply.bytes());
            }
        }
        if let Some(tls) = self.tls.as_mut() {
            while tls.wants_write() {
                tls.write_tls(&mut self.pending)?;
            }
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Read for Peer {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.pending.read(b)
    }
}
const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
fn setup(replies: &[&str], tls: Option<Arc<ServerConfig>>) -> (Client, Log) {
    let trace = Log::default();
    let lab = Lab {
        trace: trace.clone(),
        answers: replies
            .iter()
            .map(|_| vec!["93.184.216.34".parse().unwrap()])
            .collect(),
        replies: replies.iter().map(|s| s.to_string()).collect(),
        tls,
    };
    (
        Client {
            network: Box::new(lab),
            ..Client::public()
        },
        trace,
    )
}

#[test]
fn sec02_reject_before_connect() {
    let (mut client, log) = setup(&[OK], None);
    for value in [
        "file:///tmp/fixture",
        "ftp://a.test/",
        "http://name:word@a.test",
        "http://a.test/#x",
        "http://127.1/",
        "http://[::ffff:7f00:1]/",
        "http://0x7f000001/",
        "http://[fe80::1]/",
        "http://169.254.169.254/",
        "http://10.1.1.1",
        "http://100.64.0.1/",
        "http://[fc00::1]",
        "http://192.0.2.1/",
        "http://host.local",
        "http://a.test/\r\nbad",
    ] {
        assert!(client.get(value, Request::default()).is_err());
    }
    assert!(log.borrow().peers.is_empty());
    assert!(log.borrow().lookups.is_empty());
    for denied in [
        "192.0.2.7",
        "127.0.0.1",
        "::ffff:127.0.0.1",
        "fe80::1",
        "fc00::1",
        "::1",
        "2001:db8::1",
    ] {
        let result = Policy::Public.approve(&parse("https://a.test", None).unwrap(), |_, _| {
            Ok(vec![
                "93.184.216.34".parse().unwrap(),
                denied.parse().unwrap(),
            ])
        });
        assert_eq!(result, Err(Error::DeniedAddress));
    }
}

#[test]
fn sec02_pin_dns_and_revalidate_redirect() {
    let log = Log::default();
    let first = "93.184.216.34".parse().unwrap();
    let mut client = Client {
        network: Box::new(Lab {
            trace: log.clone(),
            answers: VecDeque::from([vec![first], vec!["127.0.0.1".parse().unwrap()]]),
            replies: VecDeque::from(["HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n".into()]),
            tls: None,
        }),
        ..Client::public()
    };
    assert_eq!(
        client.get("http://a.test/start", Request::default()).err(),
        Some(Error::DeniedAddress)
    );
    let observed = log.borrow();
    assert_eq!(observed.lookups, ["a.test.", "a.test."]);
    assert_eq!(observed.peers, [SocketAddr::new(first, 80)]);
    assert_eq!(observed.requests.len(), 1);
}

#[test]
fn sec02_tls_identity_expiry_and_no_fallback() {
    for (name, expired, trust) in [
        ("wrong.test", false, true),
        ("a.test", true, true),
        ("a.test", false, false),
        ("a.test", false, true),
    ] {
        let (roots, server) = certificates(name, expired);
        let (mut client, log) = setup(&[OK], Some(server));
        if trust {
            client.roots = roots;
        }
        let result = client
            .get("https://a.test:8443/path?b=1&a=%2F", Request::default())
            .map(|r| r.status);
        if name == "a.test" && !expired && trust {
            assert_eq!(result, Ok(200));
            assert!(
                log.borrow().requests[0]
                    .starts_with("GET /path?b=1&a=%2F HTTP/1.1\r\nHost: a.test:8443\r\n")
            );
        } else {
            assert_eq!(result, Err(Error::Tls));
            assert!(log.borrow().requests.is_empty());
        }
        assert_eq!(log.borrow().peers.len(), 1);
    }
}

#[test]
fn http08_redirect_scope() {
    let (roots, server) = certificates("*.example.test", false);
    for code in [301, 302, 303, 307, 308] {
        let redirect = format!("HTTP/1.1 {code} Redirect\r\nLocation: ../two#ignored\r\n\r\n");
        let (mut client, log) = setup(
            &[
                &redirect,
                "HTTP/1.1 307 Next\r\nLocation: https://b.example.test/end\r\n\r\n",
                OK,
            ],
            Some(server.clone()),
        );
        client.roots = roots.clone();
        let reply = client
            .get(
                "https://a.example.test/path/start",
                Request {
                    authorization: Some("Bearer synthetic"),
                    range: Some(7),
                    if_range: Some("\"generation\""),
                },
            )
            .unwrap();
        assert_eq!(reply.status, 200);
        let trace = log.borrow();
        assert_eq!(trace.peers.len(), 3);
        assert!(trace.requests[0].contains("If-Range:"));
        assert!(trace.requests[1].starts_with("GET /two "));
        assert!(trace.requests[1].contains("Authorization:"));
        assert!(!trace.requests[1].contains("Range:"));
        let last = &trace.requests[2];
        assert!(last.contains("Host: b.example.test"));
        for field in [
            "synthetic",
            "Authorization:",
            "Range:",
            "generation",
            "Cookie:",
            "Referer:",
        ] {
            assert!(!last.contains(field));
        }
    }
    let (mut c, t) = setup(
        &["HTTP/1.1 301 Moved\r\nLocation: http://a.example.test/\r\n\r\n"],
        Some(server),
    );
    c.roots = roots;
    assert_eq!(
        c.get("https://a.example.test", Request::default()).err(),
        Some(Error::Downgrade)
    );
    assert_eq!(t.borrow().peers.len(), 1);
}

#[test]
fn http08_loops_malformed_and_limits() {
    for (location, err) in [
        ("/start", Error::RedirectLoop),
        ("/start#part", Error::RedirectLoop),
        ("ftp://b.test", Error::Unsupported),
        ("//127.0.0.1", Error::DeniedAddress),
        ("/one\r\nLocation: /two", Error::Protocol),
    ] {
        let reply = format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\n\r\n");
        let (mut c, t) = setup(&[&reply], None);
        assert_eq!(
            c.get("http://a.test/start", Request::default()).err(),
            Some(err)
        );
        assert_eq!(t.borrow().peers.len(), 1);
    }
    let replies: Vec<_> = (1..=6)
        .map(|i| format!("HTTP/1.1 307 Next\r\nLocation: /{i}\r\n\r\n"))
        .collect();
    let (mut c, t) = setup(
        &replies.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    );
    assert_eq!(
        c.get("http://a.test/start", Request::default()).err(),
        Some(Error::RedirectLimit)
    );
    assert_eq!(t.borrow().peers.len(), 6);
}

fn stream(replies: &[&str], trusted: bool) -> (Result<()>, Vec<u8>, Log) {
    let (mut client, log) = setup(replies, None);
    let mut bytes = vec![];
    let result = client
        .receive("http://a.test/p", trusted, |b| {
            bytes.extend_from_slice(b);
            Ok(())
        })
        .map(drop);
    (result, bytes, log)
}

#[test]
fn http01_complete_and_fallback() {
    for (reply, expected) in [
        ("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", ""),
        (
            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 2\r\n\r\nab",
            "ab",
        ),
        (
            "HTTP/1.1 206 OK\r\nContent-Length: 2\r\nContent-Range: bytes 0-1/2\r\n\r\nab",
            "ab",
        ),
        (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n1\r\nb\r\n0\r\n\r\n",
            "ab",
        ),
    ] {
        let (r, bytes, t) = stream(&[reply], false);
        r.unwrap();
        assert_eq!(bytes, expected.as_bytes());
        assert!(t.borrow().requests[0].contains("Range: bytes=0-"));
    }
    let close = "HTTP/1.1 200 OK\r\n\r\nab";
    assert!(stream(&[close], false).0.is_err());
    let (res, data, _) = stream(&[close], true);
    res.unwrap();
    assert_eq!(data, b"ab");
    for extra in ["", "ETag: W/\"v\"\r\n", "ETag: \"v\"\r\nVary: *\r\n"] {
        let reply = format!(
            "HTTP/1.1 206 OK\r\n{extra}Content-Length: 1\r\nContent-Range: bytes 0-0/2\r\n\r\nx"
        );
        let (r, data, t) = stream(
            &[&reply, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab"],
            false,
        );
        r.unwrap();
        assert_eq!(data, b"ab");
        assert!(!t.borrow().requests[1].contains("Range:"));
    }
}

#[test]
fn http02_bad_framing() {
    for invalid in [
        "bytes 1-1/2",
        "bytes 0-1/1",
        "bytes 0-0/*",
        "bytes 0-9/10",
        "bytes 0--1/2",
        "bytes -1-0/2",
        "bytes 0-0/18446744073709551616",
        "bytes 0-0/1\r\nContent-Range: bytes 0-0/1",
    ] {
        let head =
            format!("HTTP/1.1 206 Bad\r\nContent-Length: 1\r\nContent-Range: {invalid}\r\n\r\nx");
        let (r, data, _) = stream(&[&head], false);
        assert!(r.is_err() && data.is_empty());
    }
    for head in [
        "206 Bad\r\nContent-Length: 1",
        "200 Bad\r\nContent-Length: +1",
        "200 Bad\r\nContent-Length: 1\r\nTransfer-Encoding: chunked",
        "200 Bad\r\nContent-Length: 1\r\nContent-Length: 1",
        "200 Bad\r\nContent-Length: 1\r\nContent-Encoding: gzip",
        "206 Bad\r\nContent-Length: 1\r\nContent-Range: bytes 0-0/1\r\nContent-Type: multipart/byteranges",
    ] {
        let (r, data, _) = stream(&[&format!("HTTP/1.1 {head}\r\n\r\nx")], false);
        assert!(r.is_err() && data.is_empty());
    }
    for bad in [
        "Content-Length: 2\r\n\r\na",
        "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n",
        "Transfer-Encoding: chunked\r\n\r\n2\r\na",
        "Transfer-Encoding: chunked\r\n\r\n0\r\n",
    ] {
        assert!(
            stream(&[&format!("HTTP/1.1 200 OK\r\n{bad}")], false)
                .0
                .is_err()
        )
    }
}

#[test]
fn http02_bounded_short_ranges_and_http08_changed_key() {
    let first = "HTTP/1.1 206 OK\r\nContent-Range: bytes 0-0/2\r\nETag: \"v\"\r\nContent-Length: 1\r\n\r\na";
    let last = "HTTP/1.1 206 OK\r\nContent-Range: bytes 1-1/2\r\nETag: \"v\"\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nb\r\n0\r\n\r\n";
    let (r, b, t) = stream(&[first, last], false);
    r.unwrap();
    assert_eq!(b, b"ab");
    assert!(t.borrow().requests[1].contains("Range: bytes=1-1\r\nIf-Range: \"v\""));
    for next in [
        last.replace("\"v\"", "\"V\""),
        last.replace("/2", "/3"),
        last.replace("1-1", "0-1"),
        last.replace("1\r\nb", "2\r\nbb"),
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx".into(),
    ] {
        let (r, b, _) = stream(&[first, &next], false);
        assert!(r.is_err());
        assert_eq!(b, b"a");
    }
    let (r, b, t) = stream(
        &[
            first,
            "HTTP/1.1 302 Found\r\nLocation: http://b.test/p\r\n\r\n",
            last,
        ],
        false,
    );
    assert_eq!(r, Err(Error::Changed));
    assert_eq!(b, b"a");
    assert_eq!(t.borrow().requests.len(), 2);
}

#[test]
fn http02_size_cap_before_first_byte_and_redirect_cancel() {
    for head in [
        "HTTP/1.1 200 OK\r\nContent-Length: 8589934593\r\n\r\nx",
        "HTTP/1.1 206 OK\r\nContent-Length: 1\r\nETag: \"tag\"\r\nContent-Range: bytes 0-0/18446744073709551615\r\n\r\nx",
    ] {
        let (r, data, t) = stream(&[head], false);
        assert!(r.is_err() && data.is_empty());
        assert_eq!(t.borrow().peers.len(), 1);
    }
    let (mut c, t) = setup(&["HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n", OK], None);
    let cancel = || !t.borrow().requests.is_empty();
    let result = c.receive_until("http://a.test/p", false, &cancel, |_| Ok(()));
    assert_eq!(result.err(), Some(Error::Canceled));
    assert_eq!(t.borrow().peers.len(), 1);
}

#[test]
fn ext01_https_playlist_remains_a_file() {
    let (roots, server) = certificates("a.test", false);
    let playlist = "#EXTM3U\nhttps://other.test/segment\n";
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{playlist}",
        playlist.len()
    );
    let (mut client, t) = setup(&[&reply], Some(server));
    client.roots = roots;
    let mut data = vec![];
    client
        .receive("https://a.test/list.m3u8", false, |b| {
            data.extend_from_slice(b);
            Ok(())
        })
        .unwrap();
    assert_eq!(data, playlist.as_bytes());
    assert_eq!(t.borrow().requests.len(), 1);
}

#[test]
fn http10_alpn_only_advertises_http11() {
    for offered in [vec!["http/1.1"], vec!["h2"], vec!["h2", "http/1.1"]] {
        let (roots, mut tls) = certificates("a.example.test", false);
        Arc::get_mut(&mut tls).unwrap().alpn_protocols = offered
            .iter()
            .map(|name| name.as_bytes().to_vec())
            .collect();
        let (mut client, log) = setup(&[OK], Some(tls));
        client.roots = roots;
        let result = client.receive("https://a.example.test/file", false, |_| Ok(()));
        let trace = log.borrow();
        assert_eq!(trace.peers.len(), 1);
        if offered.contains(&"http/1.1") {
            assert!(result.is_ok());
            assert_eq!(trace.protocols, [Some(b"http/1.1".to_vec())]);
            assert_eq!(trace.requests.len(), 1);
        } else {
            assert!(matches!(result, Err(Error::Tls)));
            assert!(trace.requests.is_empty());
        }
    }
}
