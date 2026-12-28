//! One instrumented process. The fixture and independent verifier live outside.
use serde_json::json;
use std::{
    env, fs, thread,
    time::{Duration, Instant},
};
use voodoo_engine::{
    Config, Conflict, Engine, Phase,
    http::{Client, Download, Policy, metrics},
};

fn lane(port: u16, index: usize, duration: Duration, expected: [u8; 32]) {
    let source = format!("http://127.0.0.1:{port}/object");
    let mut client = Client::loopback(port).unwrap();
    let root = env::current_dir().unwrap().join(index.to_string());
    fs::create_dir(&root).unwrap();
    let start = Instant::now();
    let mut generation = 0;
    while start.elapsed() < duration {
        let temp = tempfile::tempdir_in(&root).unwrap();
        let data = root.join("output");
        fs::create_dir(&data).unwrap();
        let mut engine = Engine::create(temp.path(), Config::default()).unwrap();
        let result = engine
            .transfer_http(
                &mut client,
                Download {
                    source: &source,
                    directory: &data,
                    stem: Some("object"),
                    expected: Some(expected),
                    conflict: Conflict::Ask,
                    resume: None,
                    private: false,
                    bytes_per_second: None,
                },
                Policy {
                    connections: 4,
                    retries: 2,
                    ..Policy::default()
                },
                || false,
            )
            .unwrap_or_else(|e| {
                eprintln!(
                    "lane {index} generation {} failed after {:?}: {e:?}",
                    generation + 1,
                    start.elapsed()
                );
                std::process::exit(1)
            });
        assert_eq!(result.phase, Phase::Completed);
        assert!(result.verified);
        drop(engine);
        temp.close().unwrap();
        generation += 1;
        println!("{}", json!({"lane": index,"generation":generation}));
        // Only the verifier removes this generation after checking the whole tree.
        let published = Instant::now();
        while data.try_exists().unwrap() {
            assert!(published.elapsed() < Duration::from_secs(60));
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn main() {
    let mut args = env::args().skip(1);
    let duration = Duration::from_secs(args.next().unwrap().parse().unwrap());
    let expected: [u8; 32] = serde_json::from_str(&args.next().unwrap()).unwrap();
    let ports: Vec<u16> = args.map(|arg| arg.parse().unwrap()).collect();
    assert_eq!(ports.len(), 8);
    thread::scope(|scope| {
        for (index, port) in ports.into_iter().enumerate() {
            scope.spawn(move || lane(port, index, duration, expected));
        }
    });
    let metrics = metrics::snapshot();
    assert_eq!((metrics.active, metrics.bytes), (0, 0));
    println!("{}", json!({"parallel":metrics}));
}
