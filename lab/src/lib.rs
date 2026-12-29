//! The lab owns all fixture knowledge. The engine only sees lengths, digests and leases.
pub mod bt;
pub mod rasterbar;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use voodoo_engine::*;
pub const MIB: u64 = 1 << 20;
pub const LARGE: u64 = 24 * MIB;

pub fn fixture(mut offset: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let hash = Sha256::new()
            .chain_update(b"VE-FIXTURE-1")
            .chain_update((offset / 4096).to_le_bytes())
            .finalize();
        let end = (len - out.len()).min(4096 - (offset % 4096) as usize);
        out.extend(
            hash.iter()
                .copied()
                .cycle()
                .skip((offset % 32) as usize)
                .take(end),
        );
        offset += end as u64;
    }
    out
}
pub fn spec(length: u64) -> TaskSpec {
    let mut h = Sha256::new();
    for off in (0..length).step_by(BLOCK) {
        h.update(fixture(off, (length - off).min(BLOCK as u64) as usize));
    }
    TaskSpec::file(length, h.finalize().into())
}

pub fn v1(private: bool) -> Vec<u8> {
    let mut info = b"d5:filesl".to_vec();
    for (name, len) in [("a.bin", 196608), ("b.bin", 131072), ("c.bin", 196608)] {
        info.extend(format!("d6:lengthi{len}e4:pathl5:{name}ee").bytes());
    }
    info.extend(b"e4:name6:ve-set12:piece lengthi262144e6:pieces40:");
    for i in [0, 262144] {
        info.extend(Sha1::digest(fixture(i, 262144)));
    }
    if private {
        info.extend(b"7:privatei1e");
    }
    info.push(b'e');
    info
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_consumer() {
        let caps = capabilities();
        assert_eq!(caps.major, 1);
        assert!(caps.offline_blocks && !caps.http && !caps.bittorrent);
        assert_eq!(
            Envelope::new(Command::Add(spec(0))).unwrap().major,
            caps.major
        );
    }
    #[test]
    fn references() {
        for (len, digest) in [
            (
                0,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                4097,
                "7ca5af2387ca92dc5d199d392bab61ba1e7f6e92e1fa1f3648677e58245951a8",
            ),
            (
                LARGE,
                "836a300e0e3d4da45a08fe3a04669dafc33b95ff60842571ee9ef2ee44e689e5",
            ),
        ] {
            assert_eq!(
                format!("{:x}", Sha256::digest(fixture(0, len as usize))),
                digest
            );
        }
        assert_eq!(v1(false).len(), 198);
        assert_eq!(
            format!("{:x}", Sha1::digest(v1(false))),
            "54a9eaba5a4629f029a91d67e6fdadce7ee3f3e5"
        );
        assert_eq!(
            format!("{:x}", Sha1::digest(v1(true))),
            "66177ea404489956aea8e96a580a6f9d5223b44a"
        );
    }
}
