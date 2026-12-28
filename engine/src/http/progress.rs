use super::*;
use crate::store::Store;
use std::io::SeekFrom;

// The last pending read is at most 64 KiB. Bound the outstanding
// sequential prefix to 512 KiB, even with arbitrarily short socket reads.
const STEP: u64 = 448 * 1024;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Extent {
    lo: u64,
    hi: u64,
    sha: [u8; 32],
}

#[derive(Default, Clone, Serialize, Deserialize)]
pub(super) struct Progress {
    pub source: Option<[u8; 32]>,
    pub total: Option<u64>,
    pub validator: Option<String>,
    pub(super) extents: Vec<Extent>,
    pub sealed: bool,
    #[serde(default)]
    pub ranged: bool,
    pub name: Option<String>,
}

impl Progress {
    pub fn holes(&self) -> Vec<std::ops::Range<u64>> {
        let mut start = 0;
        let mut gaps = Vec::new();
        for part in &self.extents {
            if start < part.lo {
                gaps.push(start..part.lo);
            }
            start = part.hi;
        }
        if let Some(total) = self.total
            && start < total
        {
            gaps.push(start..total);
        }
        gaps
    }

    pub fn first_hole(&self) -> Option<(u64, u64)> {
        let total = self.total?;
        let mut start = 0;
        for part in &self.extents {
            if start < part.lo {
                return Some((start, part.lo));
            }
            start = part.hi;
        }
        (start < total).then_some((start, total))
    }

    fn insert(&mut self, part: Extent) -> Result<()> {
        let i = self.extents.partition_point(|p| p.lo < part.lo);
        if part.lo >= part.hi
            || part.hi > self.total.unwrap_or(ve_http::MAX_BODY)
            || (i > 0 && self.extents[i - 1].hi > part.lo)
            || self.extents.get(i).is_some_and(|p| p.lo < part.hi)
        {
            return Err(Error::RecoveryConflict);
        }
        self.extents.insert(i, part);
        Ok(())
    }

    /// Check the persisted map against actual bytes. Sparse length is not coverage.
    pub fn verify(&self, file: &mut File, expected: u64) -> Result<()> {
        let size = file.metadata()?.len();
        let max = self.total.unwrap_or(ve_http::MAX_BODY);
        if max > ve_http::MAX_BODY || size > max || (self.sealed && self.total != Some(expected)) {
            return Err(Error::RecoveryConflict);
        }
        let mut count = 0;
        let mut last = 0;
        for part in &self.extents {
            if part.lo < last || part.hi <= part.lo || part.hi > size {
                return Err(Error::RecoveryConflict);
            }
            file.seek(SeekFrom::Start(part.lo))?;
            let mut sha = Sha256::new();
            let n = std::io::copy(&mut file.take(part.hi - part.lo), &mut sha)?;
            if n != part.hi - part.lo || sha.finalize()[..] != part.sha {
                return Err(Error::HashMismatch);
            }
            last = part.hi;
            count += n;
        }
        if count != expected {
            return Err(Error::RecoveryConflict);
        }
        Ok(())
    }
}

/// A single owner serializes all stage writes. Do not checkpoint a range's
/// last block until the transport has checked the complete framing.
pub(super) struct Writer {
    begin: u64,
    pub cursor: u64,
    hash: Sha256,
}
impl Writer {
    pub fn new(begin: u64) -> Self {
        Self {
            begin,
            cursor: begin,
            hash: Sha256::new(),
        }
    }
    pub fn push(
        &mut self,
        store: &Store,
        r: &mut Record,
        file: &mut File,
        block: &[u8],
    ) -> Result<()> {
        if self.cursor - self.begin >= STEP {
            self.commit(store, r, file, false)?;
        }
        let next = self
            .cursor
            .checked_add(block.len() as u64)
            .ok_or(Error::InvalidInput)?;
        if next > r.progress.total.unwrap_or(ve_http::MAX_BODY) {
            return Err(Error::InvalidInput);
        }
        file.seek(SeekFrom::Start(self.cursor))?;
        file.write_all(block)?;
        self.hash.update(block);
        self.cursor = next;
        Ok(())
    }
    pub fn commit(
        &mut self,
        store: &Store,
        r: &mut Record,
        file: &File,
        framed: bool,
    ) -> Result<()> {
        if self.cursor == self.begin && !framed {
            return Ok(());
        }
        file.sync_all()?;
        if self.cursor != self.begin {
            r.progress.insert(Extent {
                lo: self.begin,
                hi: self.cursor,
                sha: std::mem::take(&mut self.hash).finalize().into(),
            })?;
            r.view.bytes += self.cursor - self.begin;
            self.begin = self.cursor;
        }
        // Persist completion and the final durable interval together. A long
        // response can already have contributed several earlier checkpoints.
        r.progress.sealed =
            framed && r.progress.total.is_some() && r.progress.first_hole().is_none();
        store.http_save(r)
    }
}

#[test]
fn http03_exact_holes_and_no_duplicate_bytes() {
    let mut p = Progress {
        total: Some(24),
        ..Default::default()
    };
    let part = |lo, hi| Extent {
        lo,
        hi,
        sha: [0; 32],
    };
    p.insert(part(8, 12)).unwrap();
    p.insert(part(0, 5)).unwrap();
    assert_eq!(p.first_hole(), Some((5, 8)));
    assert!(p.insert(part(4, 6)).is_err());
    assert!(p.insert(part(7, 9)).is_err());
    p.insert(part(5, 8)).unwrap();
    assert_eq!(p.first_hole(), Some((12, 24)));
    p.insert(part(12, 24)).unwrap();
    assert_eq!(p.first_hole(), None);
}
