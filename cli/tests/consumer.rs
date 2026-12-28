//! The installed command and a direct API consumer share the same profile.
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::Command,
    time::Duration,
};
use voodoo_engine::{
    Config, Conflict, Engine, Phase, Shutdown,
    http::{Client, Download},
};

#[test]
fn api07_cli_and_library_agree() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".voodoo");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}/payload.bin");
    let server = std::thread::spawn(move || {
        for socket in listener.incoming().take(2) {
            let mut socket = socket.unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut read = BufReader::new(&socket);
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert!(read.read_line(&mut request).unwrap() > 0)
            }
            assert!(request.contains("Range: bytes=0-\r\n"));
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata")
                .unwrap();
        }
    });
    let mut engine = Engine::http_open(&path, Config::default()).unwrap();
    let api = engine
        .download_http(
            &mut Client::loopback(port).unwrap(),
            Download {
                source: &url,
                directory: dir.path(),
                stem: None,
                expected: None,
                conflict: Conflict::KeepBoth,
                resume: None,
                private: false,
                bytes_per_second: None,
            },
            || false,
        )
        .unwrap();
    assert!(matches!(
        engine.shutdown(Duration::from_secs(5)),
        Shutdown::Clean
    ));
    // Cargo's build-host path may be unusable when these tests run under WSL.
    let binary = std::env::current_exe().unwrap();
    let command = binary
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join(format!("voodoo{}", std::env::consts::EXE_SUFFIX));
    let out = Command::new(command)
        .current_dir(dir.path())
        .args([&url, "--loopback", &port.to_string(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    server.join().unwrap();
    let event: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let cli = &event["task"];
    let reopened = Engine::open(&path, Config::default())
        .unwrap()
        .http_list()
        .unwrap();
    assert_eq!(reopened.len(), 2);
    for task in &reopened {
        assert_eq!(task.phase, Phase::Completed);
        assert_eq!(task.bytes, api.bytes);
        assert_eq!(
            std::fs::read(dir.path().join(task.name.as_ref().unwrap())).unwrap(),
            b"data"
        );
    }
    assert_eq!(*cli, serde_json::to_value(&reopened[1]).unwrap());
    assert_eq!(cli["name"], "payload (1).bin");
}
