//! One BT-11 add per process. Only the isolated launcher supplies inputs.
use librqbit::{AddTorrent, AddTorrentOptions, AddTorrentResponse, Session, SessionOptions};
use std::fs;
use std::time::Duration;

#[tokio::main(worker_threads = 2)]
async fn main() {
    let net = fs::read_link("/proc/self/ns/net").unwrap();
    assert_ne!(
        net,
        std::path::Path::new(&std::env::var("VE_PARENT_NET").unwrap())
    );
    assert_eq!(
        fs::read_to_string("/proc/net/dev").unwrap().lines().count(),
        3
    );
    assert_eq!(
        fs::read_to_string("/proc/net/route")
            .unwrap()
            .lines()
            .count(),
        1
    );
    let bytes = fs::read("input").unwrap();
    let source = if bytes.starts_with(b"magnet:?xt=urn:bt") {
        AddTorrent::from_url(String::from_utf8(bytes).unwrap())
    } else {
        AddTorrent::from_bytes(bytes)
    };
    let session = Session::new_with_opts(
        "payload".into(),
        SessionOptions {
            dht: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            disable_upload: true,
            ipv4_only: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let options = AddTorrentOptions {
        list_only: true,
        disable_trackers: true,
        initial_peers: Some(vec!["127.0.0.1:19200".parse().unwrap()]),
        ..Default::default()
    };
    let start = std::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(8),
        session.add_torrent(source, Some(options)),
    )
    .await
    .expect("metadata timeout");
    let elapsed = start.elapsed().as_millis();
    match result {
        Ok(AddTorrentResponse::ListOnly(meta)) => {
            println!("listed {elapsed} {}", meta.info_hash.as_string())
        }
        Err(e) if e.to_string() == "magnet link didn't contain a BTv1 infohash" => {
            println!("requires-v1")
        }
        Err(e) if e.to_string() == "error decoding torrent" => println!("decode-error"),
        _ => panic!("unexpected admission result"),
    }
    session.stop().await;
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let peak = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .unwrap();
    println!("peak-KiB {}", peak.split_whitespace().nth(1).unwrap());
}
