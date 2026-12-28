//! This test needs a fresh Linux network namespace. The outer harness checks syscalls.
use super::*;
use std::{net::TcpListener, time::Duration};

#[test]
#[ignore = "run via tools/isolated.py in a new network namespace"]
fn isolated_sockets() {
    assert_eq!(std::env::var("VE_ISOLATED").as_deref(), Ok("1"));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    println!("allowed-port={port}");
    let (roots, tls) = certificates("127.0.0.1", false);
    let server = std::thread::spawn(move || {
        for reply in [
            OK,
            "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:1/\r\n\r\n",
        ] {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(StreamOwned::new(
                ServerConnection::new(tls.clone()).unwrap(),
                socket,
            ));
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
            }
            reader.get_mut().write_all(reply.as_bytes()).unwrap();
            reader.get_mut().flush().unwrap();
        }
    });
    let target = format!("https://127.0.0.1:{port}/");
    let mut client = Client::loopback(port).unwrap();
    client.roots = roots;
    let mut body = Vec::new();
    client
        .receive(&target, false, |chunk| {
            body.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();
    assert_eq!(body, b"x");
    assert_eq!(
        client.get(&target, Request::default()).err(),
        Some(Error::DeniedAddress)
    );
    server.join().unwrap();
    // The local DNS server changes its A record before the connection.
    // The first GET must reach the pinned address, the redirect must re-resolve and stop.
    let mut public = Client::public();
    let pivot = TcpListener::bind("11.22.33.44:0").unwrap();
    let port = pivot.local_addr().unwrap().port();
    println!("pivot-port={port}");
    let (roots, tls) = certificates("pivot.test", false);
    public.roots = roots;
    let server = std::thread::spawn(move || {
        let (socket, _) = pivot.accept().unwrap();
        let mut reader = BufReader::new(StreamOwned::new(
            ServerConnection::new(tls).unwrap(),
            socket,
        ));
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            assert!(reader.read_line(&mut request).unwrap() > 0);
        }
        assert!(request.contains(&format!("Host: pivot.test:{port}\r\n")));
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 302 Found\r\nLocation: /again#removed\r\n\r\n")
            .unwrap();
        reader.get_mut().flush().unwrap();
    });
    let uri = format!("https://pivot.test:{port}/start");
    assert_eq!(
        public.get(&uri, Request::default()).err(),
        Some(Error::DeniedAddress)
    );
    server.join().unwrap();
    for denied in [
        &target[..],
        "http://169.254.169.254/",
        "http://[::ffff:7f00:1]/",
        "http://192.0.2.7/",
    ] {
        assert_eq!(
            public.get(denied, Request::default()).err(),
            Some(Error::DeniedAddress)
        );
    }
}
