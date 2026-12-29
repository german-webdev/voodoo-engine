//! Inspect only synthetic ve-set inputs. Never prepare or load the native module.
use rcgen::{CertificateParams, KeyPair};
use std::io::{self, Read};
use std::path::PathBuf;
use ve_lab::{bt::*, rasterbar::Rasterbar};

fn main() {
    let mut args = std::env::args_os().skip(1);
    let first = args.next().unwrap();
    if first == "--certificate" {
        // Fresh process-local fixture. The supervisor never stores it in the kit.
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["127.0.0.1".into(), "::1".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        print!("{}{}", cert.pem(), key.serialize_pem());
        return;
    }
    let backend = Rasterbar::new(
        first.into(),
        PathBuf::from(args.next().unwrap()),
        "absent".into(),
    );
    let mut input = io::stdin().lock();
    for _ in 0..128 {
        let mut size = [0; 2];
        input.read_exact(&mut size).unwrap();
        let n = usize::from(u16::from_be_bytes(size));
        if n == 0 {
            return;
        }
        let mut data = vec![0; n];
        input.read_exact(&mut data).unwrap();
        let mut limits = Limits {
            metadata_bytes: n,
            files: 3,
            pieces: 3,
            path_bytes: 12,
            payload_bytes: 524288,
        };
        let mut kind = [0];
        input.read_exact(&mut kind).unwrap();
        match kind[0] {
            0 => (),
            1 => limits.metadata_bytes -= 1,
            2 => limits.files -= 1,
            3 => limits.pieces -= 1,
            4 => limits.path_bytes -= 1,
            5 => limits.payload_bytes -= 1,
            6 => limits.pieces = 1,
            _ => panic!("Unknown test"),
        }
        match backend.inspect(&data, &limits) {
            Err(Error::Invalid) => {
                assert!(backend.admitted_digest().is_none());
                println!("invalid");
            }
            Ok(m) => {
                assert!(!m.private);
                assert_eq!(m.files.len(), 3);
                for (i, port) in [19080, 19081].into_iter().enumerate() {
                    assert_eq!(m.trackers[i], [format!("http://127.0.0.1:{port}/announce")]);
                }
                assert_eq!(m.trackers.len(), 2);
                for (i, (name, n)) in [("a.bin", 196608), ("b.bin", 131072), ("c.bin", 196608)]
                    .into_iter()
                    .enumerate()
                {
                    let file = &m.files[i];
                    assert_eq!(file.id as usize, i);
                    assert_eq!(file.components, ["ve-set", name]);
                    assert_eq!(file.bytes, n);
                }
                let format = match m.format {
                    Format::V1 => "v1",
                    Format::V2 => "v2",
                    Format::Hybrid => "hybrid",
                };
                print!("{format}-");
                for b in backend.admitted_digest().unwrap() {
                    print!("{b:02x}");
                }
                print!(":");
                for b in m.id {
                    print!("{b:02x}");
                }
                println!();
            }
            _ => panic!("Unconfirmed inspection"),
        }
    }
    panic!("Unexpected batch length")
}
