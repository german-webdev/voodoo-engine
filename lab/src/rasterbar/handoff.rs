//! A single-use checkpoint in the lab owner's trusted profile. The checksum
//! detects corruption and scope changes. It cannot authenticate an untrusted
//! file or protect against rollback of the entire profile.
use super::{BUILD, Result, validate_reply};
use crate::bt::Error;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::Path;

pub(super) fn binding(
    task: u64,
    epoch: u64,
    source: [u8; 32],
    request: &Value,
    published: &Path,
) -> [u8; 32] {
    // Includes the exact source, staging root, tracker, rate and both limits.
    let scope = json!(["seed-v1", BUILD, task, epoch, source, request, published]);
    Sha256::digest(scope.to_string().as_bytes()).into()
}

pub(super) fn history(report: &Value) -> Value {
    json!([
        report["uploaded"],
        report["elapsed"],
        report["file_id"],
        report["staging_id"]
    ])
}

fn checksum(binding: [u8; 32], payload: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(binding)
        .chain_update(payload)
        .finalize()
        .into()
}

fn lock(file: &mut File) -> Result<()> {
    file.try_lock().map_err(|_| Error::Blocked)?;
    if !file.metadata().map_err(|_| Error::Storage)?.is_file() {
        return Err(Error::Storage);
    }
    file.rewind().map_err(|_| Error::Storage)
}

pub(super) fn write(mut file: File, binding: [u8; 32], report: &Value) -> Result<()> {
    lock(&mut file)?;
    if file.metadata().map_err(|_| Error::Storage)?.len() != 0 {
        return Err(Error::Storage);
    }
    let payload = report.to_string();
    file.write_all(&checksum(binding, payload.as_bytes()))
        .and_then(|_| file.write_all(payload.as_bytes()))
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Storage)
}

pub(super) fn consume(mut file: File, binding: [u8; 32]) -> Result<Value> {
    lock(&mut file)?;
    let mut record = Vec::new();
    Read::by_ref(&mut file)
        .take(1025)
        .read_to_end(&mut record)
        .map_err(|_| Error::Storage)?;
    if !(33..=1024).contains(&record.len()) {
        return Err(Error::Blocked);
    }
    let (digest, payload) = record.split_at(32);
    if checksum(binding, payload) != digest {
        return Err(Error::Blocked);
    }
    let report = serde_json::from_slice(payload).map_err(|_| Error::Invalid)?;
    let report = validate_reply(report, Some("seed_sample"))?;
    if report["state"] != "manual" || report["peers"] != 0 {
        return Err(Error::Blocked);
    }
    // Consume on the same locked handle before any native prepare. Even
    // process loss after this barrier cannot reuse the previous counters.
    file.write_all(&[0])
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Storage)?;
    Ok(history(&report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};

    fn sample() -> Value {
        json!({"uploaded": 311296, "elapsed": 777777777, "state": "manual",
            "peers": 0, "file_id": "a".repeat(64), "staging_id": "b".repeat(64)})
    }

    #[test]
    fn only_a_matching_successor_can_spend_the_checkpoint_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checkpoint");
        let open = || {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap()
        };
        let scope = |task, epoch, source, rate, published: &str| {
            binding(
                task,
                epoch,
                [source; 32],
                &json!({"rate": rate}),
                Path::new(published),
            )
        };
        let key = scope(1, 2, 3, 65536, "result");
        write(File::create_new(&path).unwrap(), key, &sample()).unwrap();
        let original = fs::read(&path).unwrap();
        assert_eq!(write(open(), key, &sample()), Err(Error::Storage));
        for other in [
            scope(0, 2, 3, 65536, "result"),
            scope(1, 3, 3, 65536, "result"),
            scope(1, 2, 4, 65536, "result"),
            scope(1, 2, 3, 65537, "result"),
            scope(1, 2, 3, 65536, "other"),
        ] {
            assert_eq!(consume(open(), other), Err(Error::Blocked));
        }
        let held = open();
        held.try_lock().unwrap();
        assert_eq!(consume(open(), key), Err(Error::Blocked));
        drop(held);
        assert!(consume(File::open(&path).unwrap(), key).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(consume(open(), key).unwrap(), history(&sample()));
        assert_eq!(consume(open(), key), Err(Error::Blocked));
    }

    #[test]
    fn partial_corrupt_or_active_records_do_not_restore() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checkpoint");
        let key = [5; 32];
        let attempt = || {
            consume(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .unwrap(),
                key,
            )
        };
        write(File::create_new(&path).unwrap(), key, &sample()).unwrap();
        let bytes = fs::read(&path).unwrap();
        for n in [0, 31, 32, bytes.len() - 1] {
            fs::write(&path, &bytes[..n]).unwrap();
            assert!(attempt().is_err());
        }
        let mut bad = bytes;
        bad[40] ^= 1;
        fs::write(&path, bad).unwrap();
        assert!(attempt().is_err());
        fs::write(&path, [0; 1025]).unwrap();
        assert!(attempt().is_err());
        for (name, value) in [
            ("peers", json!(1)),
            ("state", json!("seeding")),
            ("elapsed", json!(-1)),
            ("uploaded", Value::Null),
        ] {
            let mut invalid = sample();
            invalid[name] = value;
            write(File::create(&path).unwrap(), key, &invalid).unwrap();
            assert!(attempt().is_err());
        }
    }
}
