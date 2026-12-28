//! OS boundary. Only internal, single-component names reach child operations.
use crate::{Error, Result, queue::Identity};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

#[cfg(windows)]
mod native {
    use super::*;
    use std::os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use windows_sys::Win32::Storage::FileSystem::*;

    fn info(f: &File) -> Result<BY_HANDLE_FILE_INFORMATION> {
        let mut i = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: f owns a live handle; i has the required size and alignment.
        if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut i) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(i)
    }
    pub fn identity(f: &File) -> Result<Identity> {
        let i = info(f)?;
        if i.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (!f.metadata()?.is_dir() && i.nNumberOfLinks != 1)
        {
            return Err(Error::UnsafePath);
        }
        Ok(Identity(
            i.dwVolumeSerialNumber as u64,
            ((i.nFileIndexHigh as u64) << 32) | i.nFileIndexLow as u64,
        ))
    }
    pub fn options(o: &mut OpenOptions, dir: bool, delete: bool) {
        o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .share_mode(if dir {
                FILE_SHARE_READ | FILE_SHARE_WRITE
            } else {
                FILE_SHARE_READ
            });
        if delete {
            if dir {
                o.access_mode(DELETE | FILE_READ_ATTRIBUTES);
            } else {
                o.access_mode(DELETE | FILE_GENERIC_READ).share_mode(0);
            }
        }
    }
    pub fn path(_: &File, p: &Path) -> PathBuf {
        p.to_owned()
    }
    pub fn sync(_: &File) -> Result<()> {
        Ok(())
    }
    pub fn reparse(m: &std::fs::Metadata) -> bool {
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    pub(super) fn delete(f: &File) -> Result<()> {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: mark the very same exclusive, verified handle for deletion
        // on close. No name is looked up after the last identity check.
        let ok = unsafe {
            SetFileInformationByHandle(
                f.as_raw_handle(),
                FileDispositionInfo,
                std::ptr::from_ref(&info).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
    pub fn rename(file: &File, _src: &Path, dst: &Path) -> Result<()> {
        let name: Vec<u16> = dst.as_os_str().encode_wide().collect();
        let size = size_of::<FILE_RENAME_INFO>() + 2 * name.len();
        let mut storage = vec![0u64; size.div_ceil(8)];
        let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: zero-initialized aligned storage includes the trailing UTF-16
        // array. RootDirectory is NULL, ReplaceIfExists is FALSE. No pointers
        // escape this synchronous call. The handle was opened with DELETE.
        let ok = unsafe {
            (*info).FileNameLength = (name.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
                name.len(),
            );
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileRenameInfo,
                info.cast(),
                size as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
}
#[cfg(any(target_os = "linux", target_os = "android"))]
mod native {
    use super::*;
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    };
    pub fn identity(f: &File) -> Result<Identity> {
        let m = f.metadata()?;
        if !m.is_dir() && (!m.is_file() || m.nlink() != 1) {
            return Err(Error::UnsafePath);
        }
        Ok(Identity(m.dev(), m.ino()))
    }
    pub fn options(o: &mut OpenOptions, dir: bool, _delete: bool) {
        o.mode(0o600).custom_flags(
            libc::O_NOFOLLOW | libc::O_NONBLOCK | if dir { libc::O_DIRECTORY } else { 0 },
        );
    }
    pub fn path(f: &File, _: &Path) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()))
    }
    pub fn sync(f: &File) -> Result<()> {
        Ok(f.sync_all()?)
    }
    pub fn reparse(m: &std::fs::Metadata) -> bool {
        m.is_symlink()
    }
    pub fn rename(_file: &File, src: &Path, dst: &Path) -> Result<()> {
        use std::ffi::CString;
        let a = CString::new(src.as_os_str().as_bytes()).map_err(|_| Error::UnsafePath)?;
        let b = CString::new(dst.as_os_str().as_bytes()).map_err(|_| Error::UnsafePath)?;
        // SAFETY: two live NUL-terminated paths rooted at pinned directory fds.
        #[cfg(target_os = "linux")]
        let status = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                a.as_ptr(),
                libc::AT_FDCWD,
                b.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        // SAFETY: Android API 26 has no dependency on a glibc wrapper.
        // Bit 0 is RENAME_NOREPLACE. ENOSYS fails closed.
        #[cfg(target_os = "android")]
        let status = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                a.as_ptr(),
                libc::AT_FDCWD,
                b.as_ptr(),
                1u32,
            )
        };
        if status != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
}
pub(crate) use native::identity;

pub(crate) struct Dir {
    pub path: PathBuf,
    file: File,
    _parents: Vec<File>,
}
fn checked_open(p: &Path, dir: bool, new: bool, write: bool, delete: bool) -> Result<File> {
    if !new {
        let m = p.symlink_metadata()?;
        if native::reparse(&m) || if dir { !m.is_dir() } else { !m.is_file() } {
            return Err(Error::UnsafePath);
        }
    }
    let mut o = OpenOptions::new();
    o.read(true).write(write).create_new(new);
    native::options(&mut o, dir, delete);
    let f = o.open(p)?;
    if f.metadata()?.is_dir() != dir {
        return Err(Error::UnsafePath);
    }
    identity(&f)?;
    Ok(f)
}
pub(crate) fn mkdir(p: &Path) -> Result<()> {
    let b = &mut std::fs::DirBuilder::new();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    Ok(b.create(p)?)
}
impl Dir {
    pub fn profile(p: &Path) -> Result<Self> {
        use std::path::Component;
        if !p.is_absolute() || p.parent().is_none() {
            return Err(Error::UnsafePath);
        }
        let mut parents = vec![];
        let mut path = PathBuf::new();
        for c in p.components() {
            match c {
                #[cfg(windows)]
                Component::Prefix(prefix)
                    if matches!(prefix.kind(), std::path::Prefix::Disk(_)) =>
                {
                    path.push(c);
                    continue;
                }
                Component::RootDir => {
                    path.push(c);
                    continue;
                }
                Component::Normal(name) => path.push(name),
                _ => return Err(Error::UnsafePath),
            }
            let f = checked_open(&path, true, false, false, false)?;
            path = native::path(&f, &path);
            parents.push(f);
        }
        let file = parents.pop().ok_or(Error::UnsafePath)?;
        Ok(Self {
            path,
            file,
            _parents: parents,
        })
    }
    pub fn id(&self) -> Result<Identity> {
        identity(&self.file)
    }
    pub fn child(&self, name: &str, new: bool) -> Result<Self> {
        let p = self.path.join(name);
        if new {
            mkdir(&p)?;
            self.sync()?;
        }
        let file = checked_open(&p, true, false, false, false)?;
        if identity(&file)?.0 != self.id()?.0 {
            return Err(Error::UnsafePath);
        }
        Ok(Self {
            path: native::path(&file, &p),
            file,
            _parents: vec![],
        })
    }
    pub fn file(&self, name: &str, new: bool, write: bool) -> Result<File> {
        let file = checked_open(&self.path.join(name), false, new, write, false)?;
        if identity(&file)?.0 != self.id()?.0 {
            return Err(Error::UnsafePath);
        }
        Ok(file)
    }
    pub fn exists(&self, name: &str) -> Result<bool> {
        match self.path.join(name).symlink_metadata() {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
    #[cfg(windows)]
    pub fn delete_file(
        &self,
        name: &str,
        expected: Identity,
        verify: impl FnOnce(&mut File) -> Result<()>,
    ) -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        };
        let mut f = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | DELETE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.path.join(name))?;
        if !f.metadata()?.is_file() || identity(&f)? != expected {
            return Err(Error::Identity);
        }
        verify(&mut f)?;
        if identity(&f)? != expected {
            return Err(Error::Identity);
        }
        native::delete(&f)
    }
    pub fn sync(&self) -> Result<()> {
        native::sync(&self.file)
    }
    pub fn publish(&self, tree: bool, expected: Identity, root: &Self, name: &str) -> Result<()> {
        self.rename("payload", tree, expected, root, name)
    }
    #[cfg(feature = "http")]
    pub fn publish_part(
        &self,
        stage: &str,
        name: &str,
        verify: impl FnOnce(&mut File) -> Result<()>,
    ) -> Result<()> {
        let source = self.path.join(stage);
        let mut file = checked_open(&source, false, false, false, true)?;
        let expected = identity(&file)?;
        #[cfg(unix)]
        let stamp = |f: &File| -> Result<_> {
            use std::os::unix::fs::MetadataExt;
            let m = f.metadata()?;
            Ok((
                m.len(),
                m.ctime(),
                m.ctime_nsec(),
                m.mtime(),
                m.mtime_nsec(),
            ))
        };
        #[cfg(unix)]
        let before = stamp(&file)?;
        verify(&mut file)?;
        // Unix rename uses a name. Recheck that it still denotes the object we
        // just read. Output directories must exclude hostile concurrent writers.
        #[cfg(unix)]
        if identity(&self.file(stage, false, false)?)? != expected || stamp(&file)? != before {
            return Err(Error::Identity);
        }
        native::rename(&file, &source, &self.path.join(name))?;
        drop(file);
        if identity(&self.file(name, false, false)?)? != expected {
            return Err(Error::Identity);
        }
        Ok(())
    }
    fn rename(
        &self,
        from: &str,
        tree: bool,
        expected: Identity,
        root: &Self,
        name: &str,
    ) -> Result<()> {
        let source = self.path.join(from);
        let file = checked_open(&source, tree, false, false, true)?;
        if identity(&file)? != expected {
            return Err(Error::Identity);
        }
        native::rename(&file, &source, &root.path.join(name))
    }
}

#[cfg(all(test, feature = "http", target_os = "linux"))]
#[test]
fn http09_replacement_during_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = Dir::profile(tmp.path()).unwrap();
    let source = tmp.path().join("stage");
    std::fs::write(&source, b"good").unwrap();
    let result = dir.publish_part("stage", "done", |f| {
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(f, &mut bytes)?;
        assert_eq!(bytes, b"good");
        std::fs::rename(&source, tmp.path().join("old"))?;
        std::fs::write(&source, b"evil")?;
        Ok(())
    });
    assert_eq!(result, Err(Error::Identity));
    assert!(!dir.exists("done").unwrap());
    assert_eq!(std::fs::read(source).unwrap(), b"evil");
}
