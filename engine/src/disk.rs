use crate::{
    platform::{Dir, identity},
    queue::{Artifact, Extent, Task},
    *,
};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use unicode_normalization::UnicodeNormalization;

/// Only single, portable components are accepted. Decode wire encodings upstream.
pub fn validate_name(name: &str) -> Result<()> {
    let bad = || Err(Error::UnsafePath);
    if name.is_empty() || name.len()>255 || name.encode_utf16().count()>255 || name.ends_with([' ','.'])
        || name.chars().any(|c|c.is_control() || matches!(c,'/'|'\\'|':'|'<'|'>'|'"'|'|'|'?'|'*'|'%'|'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
        || !name.nfc().eq(name.chars()){return bad()}
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|p| {
        stem.strip_prefix(p)
            .is_some_and(|s| s.chars().count() == 1 && "0123456789¹²³".contains(s))
    }) {
        return bad();
    }
    Ok(())
}
pub fn numbered(name: &str, tree: bool, copy: u8) -> Result<String> {
    validate_name(name)?;
    if copy == 0 {
        return Ok(name.to_owned());
    }
    let mut pivot = name.len();
    if !tree {
        pivot = name.rfind('.').filter(|i| *i != 0).unwrap_or(pivot);
        for ext in [".tar.xz", ".tar.gz", ".tar.bz2", ".tar.zst"] {
            if name.to_ascii_lowercase().ends_with(ext) && name.len() > ext.len() {
                pivot = name.len() - ext.len();
            }
        }
    }
    let out = format!("{} ({copy}){}", &name[..pivot], &name[pivot..]);
    validate_name(&out)?;
    Ok(out)
}

impl Layout {
    pub(crate) fn name(self, copy: u8) -> Result<String> {
        numbered(
            match self {
                Self::File => "sample.bin",
                Self::Bare => "sample",
                Self::TreeV1 => "ve-set",
                Self::Archive => "архив.tar.xz",
            },
            self == Self::TreeV1,
            copy,
        )
    }
}
pub(crate) fn root_name(t: &Task) -> String {
    format!("out-{}", t.spec.root)
}
fn stage_name(key: Id) -> String {
    format!(".ve-{}", key.hex())
}
fn tree(t: &Task) -> bool {
    t.spec.layout == Layout::TreeV1
}
fn parts(t: &Task) -> Vec<(&'static str, u64)> {
    if tree(t) {
        vec![("a.bin", 196608), ("b.bin", 131072), ("c.bin", 196608)]
    } else {
        vec![("payload", t.spec.length)]
    }
}

pub(crate) fn create(profile: &Dir, t: &Task, expected: queue::Identity) -> Result<Artifact> {
    let root = profile.child(&root_name(t), false)?;
    if root.id()? != expected {
        return Err(Error::Identity);
    }
    // A previous attempt may have crashed after mkdir but before commit.
    // Never adopt or remove an object without a committed identity.
    let key = Id::new()?;
    let stage = root.child(&stage_name(key), true)?;
    let folder = if tree(t) {
        Some(stage.child("payload", true)?)
    } else {
        None
    };
    let d = folder.as_ref().unwrap_or(&stage);
    let mut files = vec![];
    for (name, _) in parts(t) {
        let f = d.file(name, true, true)?;
        files.push(identity(&f)?);
        f.sync_all()?;
    }
    d.sync()?;
    stage.sync()?;
    Ok(Artifact {
        stage_key: Some(key),
        root: root.id()?,
        stage: stage.id()?,
        payload: if tree(t) { d.id()? } else { files[0] },
        files,
    })
}
fn artifact(t: &Task) -> Result<&Artifact> {
    t.artifact.as_ref().ok_or(Error::Identity)
}
fn root(profile: &Dir, t: &Task) -> Result<Dir> {
    let r = profile.child(&root_name(t), false)?;
    if r.id()? != artifact(t)?.root {
        return Err(Error::Identity);
    }
    Ok(r)
}
fn stage(root: &Dir, t: &Task) -> Result<Dir> {
    let key = artifact(t)?.stage_key.unwrap_or_else(|| t.id());
    let d = root.child(&stage_name(key), false)?;
    if d.id()? != artifact(t)?.stage {
        return Err(Error::Identity);
    }
    Ok(d)
}

fn visit(
    t: &Task,
    dir: &Dir,
    name: &str,
    write: bool,
    mut op: impl FnMut(&mut std::fs::File, u64, u64) -> Result<()>,
) -> Result<()> {
    let a = artifact(t)?;
    let folder = if tree(t) {
        Some(dir.child(name, false)?)
    } else {
        None
    };
    if let Some(d) = &folder
        && (d.id()? != a.payload || std::fs::read_dir(&d.path)?.count() != 3)
    {
        return Err(Error::Identity);
    }
    let d = folder.as_ref().unwrap_or(dir);
    let mut start = 0;
    for (i, (part, size)) in parts(t).into_iter().enumerate() {
        let mut f = d.file(if tree(t) { part } else { name }, false, write)?;
        if Some(&identity(&f)?) != a.files.get(i) {
            return Err(Error::Identity);
        }
        op(&mut f, start, size)?;
        if Some(&identity(&f)?) != a.files.get(i) {
            return Err(Error::Identity);
        }
        start += size;
    }
    Ok(())
}

pub(crate) fn write(profile: &Dir, t: &Task, bytes: &[u8], o: &dyn Observer) -> Result<Extent> {
    let r = root(profile, t)?;
    let d = stage(&r, t)?;
    let lo = t.view.durable;
    let hi = lo
        .checked_add(bytes.len() as u64)
        .filter(|n| *n <= t.spec.length)
        .ok_or(Error::Protocol)?;
    visit(t, &d, "payload", true, |file, base, len| {
        let first = lo.max(base);
        let last = hi.min(base + len);
        if first >= last {
            return Ok(());
        }
        file.seek(SeekFrom::Start(first - base))?;
        let piece = &bytes[(first - lo) as usize..(last - lo) as usize];
        o.at(Point::BeforeWrite)?;
        let split = piece.len() / 2;
        file.write_all(&piece[..split])?;
        o.at(Point::ShortWrite)?;
        file.write_all(&piece[split..])?;
        o.at(Point::AfterWrite)?;
        o.at(Point::BeforeSync)?;
        file.sync_all()?;
        o.at(Point::AfterSync)?;
        Ok(())
    })?;
    Ok(Extent {
        end: hi,
        digest: Sha256::digest(bytes).into(),
    })
}

/// Stream over file boundaries. Ignore uncommitted suffixes, never extend D on open.
fn verify(t: &Task, d: &Dir, name: &str, complete: bool) -> Result<()> {
    if t.view.durable > t.spec.length || (complete && t.view.durable != t.spec.length) {
        return Err(Error::HashMismatch);
    }
    let mut extents = t.extents.iter();
    let mut current = extents.next();
    let mut chunk = Sha256::new();
    let mut whole = Sha256::new();
    let mut buf = [0; 65536];
    let mut pos = 0;
    visit(t, d, name, false, |f, base, len| {
        let actual = f.metadata()?.len();
        if actual > len || (complete && actual != len) {
            return Err(Error::HashMismatch);
        }
        let end = (base + len).min(t.view.durable);
        while pos < end {
            let extent = current.ok_or(Error::CorruptStore)?;
            if extent.end <= pos || extent.end > t.view.durable {
                return Err(Error::CorruptStore);
            }
            let n = (extent.end.min(end) - pos).min(buf.len() as u64) as usize;
            f.read_exact(&mut buf[..n])
                .map_err(|_| Error::HashMismatch)?;
            whole.update(&buf[..n]);
            chunk.update(&buf[..n]);
            pos += n as u64;
            if pos == extent.end {
                if chunk.finalize_reset()[..] != extent.digest {
                    return Err(Error::HashMismatch);
                }
                current = extents.next();
            }
        }
        Ok(())
    })?;
    if current.is_some() || pos != t.view.durable {
        return Err(Error::CorruptStore);
    }
    if complete && whole.finalize()[..] != t.spec.sha256 {
        return Err(Error::HashMismatch);
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn delete_result(profile: &Dir, t: &Task) -> Result<()> {
    if tree(t) {
        return Err(Error::Denied);
    }
    let r = root(profile, t)?;
    let name = t
        .spec
        .layout
        .name(t.view.result.ok_or(Error::InvalidTransition)?.copy)?;
    r.delete_file(&name, artifact(t)?.payload, |f| {
        let mut hash = Sha256::new();
        if f.metadata()?.len() != t.spec.length {
            return Err(Error::HashMismatch);
        }
        std::io::copy(f, &mut hash)?;
        if hash.finalize()[..] != t.spec.sha256 {
            return Err(Error::HashMismatch);
        }
        Ok(())
    })
}
pub(crate) fn verify_stage(profile: &Dir, t: &Task) -> Result<()> {
    let r = root(profile, t)?;
    verify(t, &stage(&r, t)?, "payload", true)
}

pub(crate) fn select(profile: &Dir, t: &Task, all: &[Task], first: u8) -> Result<Publication> {
    let r = root(profile, t)?;
    let mut used = std::collections::HashSet::new();
    for entry in std::fs::read_dir(&r.path)? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| Error::UnsafePath)?;
        used.insert(name.nfc().collect::<String>().to_uppercase());
    }
    let id = match t.intent {
        Some(p) => p.id,
        None => Id::new()?,
    };
    for copy in first..100 {
        let name = t.spec.layout.name(copy)?;
        if !used.contains(&name.to_uppercase())
            && !all.iter().any(|a| {
                a.id() != t.id()
                    && a.spec.root == t.spec.root
                    && a.spec.layout == t.spec.layout
                    && a.intent.is_some_and(|p| p.copy == copy)
            })
        {
            return Ok(Publication { id, copy });
        }
        if t.spec.conflict == Conflict::Ask {
            break;
        }
    }
    Err(Error::ExistingTarget)
}
pub(crate) fn publish(profile: &Dir, t: &Task, o: &dyn Observer) -> Result<()> {
    let r = root(profile, t)?;
    let d = stage(&r, t)?;
    let name = t.spec.layout.name(t.intent.ok_or(Error::Internal)?.copy)?;
    o.at(Point::BeforeRename)?;
    verify(t, &d, "payload", true)?;
    d.publish(tree(t), artifact(t)?.payload, &r, &name)?;
    o.at(Point::AfterRename)?;
    o.at(Point::BeforeDirectorySync)?;
    d.sync()?;
    r.sync()?;
    o.at(Point::AfterDirectorySync)?;
    verify(t, &r, &name, true)
}

pub(crate) fn recover(profile: &Dir, t: &Task) -> Result<Option<Publication>> {
    if t.artifact.is_none() {
        if t.view.durable != 0 || t.intent.is_some() || t.view.result.is_some() {
            return Err(Error::CorruptStore);
        }
        return Ok(None);
    }
    let r = root(profile, t)?;
    if let Some(p) = t.view.result {
        let name = t.spec.layout.name(p.copy)?;
        if !r.exists(&name)? {
            return Err(Error::MissingResult);
        }
        verify(t, &r, &name, true)?;
        return Ok(None);
    }
    let d = stage(&r, t)?;
    if let Some(p) = t.intent {
        let name = t.spec.layout.name(p.copy)?;
        return match (d.exists("payload")?, r.exists(&name)?) {
            (true, false) => {
                verify(t, &d, "payload", true)?;
                Ok(None)
            }
            (false, true) => {
                verify(t, &r, &name, true).map_err(|_| Error::RecoveryConflict)?;
                d.sync()?;
                r.sync()?;
                Ok(Some(p))
            }
            _ => Err(Error::RecoveryConflict),
        };
    }
    verify(t, &d, "payload", false)?;
    Ok(None)
}
