use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use smbd_core::path::CanonicalRelPath;
use smbd_core::state::{
    FILE_CREATE, FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_SUPERSEDE,
};

// Linux openat2(2) constants (linux/openat2.h).
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_CONFINED: u64 = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

// SMB2 Create Options (MS-SMB2 2.2.13).
pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
pub const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;

// SMB2 File Attributes (MS-FSCC 2.6).
pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;

// SMB2 CreateAction values (MS-SMB2 2.2.14).
pub const ACTION_SUPERSEDED: u32 = 0;
pub const ACTION_OPENED: u32 = 1;
pub const ACTION_CREATED: u32 = 2;
pub const ACTION_OVERWRITTEN: u32 = 3;

/// Windows FILETIME epoch offset (1601-01-01 to 1970-01-01 in seconds).
const FILETIME_UNIX_DIFF_SECS: i64 = 11_644_473_600;

pub fn unix_to_filetime(secs: i64, nanos: i64) -> u64 {
    let s = secs.saturating_add(FILETIME_UNIX_DIFF_SECS);
    if s < 0 {
        return 0;
    }
    (s as u64)
        .saturating_mul(10_000_000)
        .saturating_add((nanos.max(0) as u64) / 100)
}

pub fn filetime_to_timespec(ft: u64) -> libc::timespec {
    let min_ft = (FILETIME_UNIX_DIFF_SECS as u64).saturating_mul(10_000_000);
    if ft < min_ft {
        return libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        };
    }
    let since_unix_100ns = ft - min_ft;
    let secs = since_unix_100ns / 10_000_000;
    let rem_100ns = since_unix_100ns % 10_000_000;
    if secs > i64::MAX as u64 {
        return libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        };
    }
    libc::timespec {
        tv_sec: secs as i64,
        tv_nsec: (rem_100ns * 100) as i64,
    }
}

pub fn now_filetime() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    unix_to_filetime(dur.as_secs() as i64, dur.subsec_nanos() as i64)
}

#[derive(Clone, Debug)]
pub struct FileMetadata {
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub file_attributes: u32,
    pub inode: u64,
    pub nlink: u32,
    pub is_dir: bool,
}

#[derive(Clone, Debug)]
pub struct DirEntryMeta {
    pub name: String,
    pub meta: FileMetadata,
}

#[derive(Clone, Debug)]
pub struct FsStats {
    pub total_blocks: u64,
    pub free_blocks: u64,
    pub avail_blocks: u64,
    pub block_size: u32,
}

/// Share root directory descriptor enforcing `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
pub struct ShareFs {
    root_fd: OwnedFd,
}

impl ShareFs {
    pub fn open_root(path: &Path) -> io::Result<Self> {
        let c_path = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in share path"))?;
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(ShareFs { root_fd: owned })
    }

    /// Low-level `openat2` relative to `dir_fd` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`.
    fn openat2_confined(
        dir_fd: RawFd,
        rel_cstr: &CStr,
        flags: u64,
        mode: u64,
    ) -> io::Result<OwnedFd> {
        let how = OpenHow {
            flags: flags | (libc::O_CLOEXEC as u64),
            mode,
            resolve: RESOLVE_CONFINED,
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir_fd,
                rel_cstr.as_ptr(),
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    fn path_to_cstring(path: &CanonicalRelPath) -> io::Result<CString> {
        let bytes = path.to_linux_rel_bytes();
        CString::new(bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))
    }

    /// Opens the parent directory of `path` using `openat2(RESOLVE_CONFINED)` and returns `(parent_fd, leaf_cstr)`.
    fn open_parent_and_leaf(&self, path: &CanonicalRelPath) -> io::Result<(OwnedFd, CString)> {
        if path.components.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "share root has no parent",
            ));
        }
        let leaf = CString::new(path.components.last().unwrap().as_slice())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in leaf"))?;
        let parent_path = CanonicalRelPath {
            components: path.components[..path.components.len() - 1].to_vec(),
        };
        let parent_cstr = Self::path_to_cstring(&parent_path)?;
        let parent_fd = Self::openat2_confined(
            self.root_fd.as_raw_fd(),
            &parent_cstr,
            (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
            0,
        )?;
        Ok((parent_fd, leaf))
    }

    /// Opens or creates a file or directory under `/data` using `openat2(RESOLVE_CONFINED)`.
    pub fn open_or_create(
        &self,
        path: &CanonicalRelPath,
        create_disposition: u32,
        create_options: u32,
        want_write: bool,
    ) -> io::Result<(OwnedFd, FileMetadata, u32)> {
        let want_dir = (create_options & FILE_DIRECTORY_FILE) != 0;
        let want_non_dir = (create_options & FILE_NON_DIRECTORY_FILE) != 0;
        let rel_cstr = Self::path_to_cstring(path)?;

        // Share root itself is always an existing directory.
        if path.components.is_empty() {
            if want_non_dir {
                return Err(io::Error::from_raw_os_error(libc::EISDIR));
            }
            let fd = Self::openat2_confined(
                self.root_fd.as_raw_fd(),
                &rel_cstr,
                (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
                0,
            )?;
            let meta = fstat_meta(fd.as_raw_fd())?;
            return Ok((fd, meta, ACTION_OPENED));
        }

        // Directory open / create path.
        if want_dir {
            let mut action = ACTION_OPENED;
            match create_disposition {
                FILE_CREATE => {
                    let (parent_fd, leaf) = self.open_parent_and_leaf(path)?;
                    let rc = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), leaf.as_ptr(), 0o755) };
                    if rc < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    action = ACTION_CREATED;
                }
                FILE_OPEN_IF => {
                    if let Ok((parent_fd, leaf)) = self.open_parent_and_leaf(path) {
                        let rc =
                            unsafe { libc::mkdirat(parent_fd.as_raw_fd(), leaf.as_ptr(), 0o755) };
                        if rc == 0 {
                            action = ACTION_CREATED;
                        } else {
                            let err = io::Error::last_os_error();
                            if err.raw_os_error() != Some(libc::EEXIST) {
                                return Err(err);
                            }
                        }
                    }
                }
                FILE_OPEN => {}
                _ => return Err(io::Error::from_raw_os_error(libc::EINVAL)),
            }
            let fd = Self::openat2_confined(
                self.root_fd.as_raw_fd(),
                &rel_cstr,
                (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
                0,
            )?;
            let meta = fstat_meta(fd.as_raw_fd())?;
            return Ok((fd, meta, action));
        }

        // Regular file (or ambiguous existing directory when neither flag is forced).
        let access_flags: u64 = if want_write {
            libc::O_RDWR as u64
        } else {
            libc::O_RDONLY as u64
        };

        let (fd, action) = match create_disposition {
            FILE_OPEN => {
                // If opening without O_RDWR or if target is a directory, fallback to O_RDONLY|O_DIRECTORY.
                match Self::openat2_confined(self.root_fd.as_raw_fd(), &rel_cstr, access_flags, 0) {
                    Ok(fd) => (fd, ACTION_OPENED),
                    Err(e) if e.raw_os_error() == Some(libc::EISDIR) && !want_non_dir => {
                        let fd = Self::openat2_confined(
                            self.root_fd.as_raw_fd(),
                            &rel_cstr,
                            (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
                            0,
                        )?;
                        (fd, ACTION_OPENED)
                    }
                    Err(e) => return Err(e),
                }
            }
            FILE_CREATE => {
                let fd = Self::openat2_confined(
                    self.root_fd.as_raw_fd(),
                    &rel_cstr,
                    access_flags | (libc::O_CREAT | libc::O_EXCL) as u64,
                    0o644,
                )?;
                (fd, ACTION_CREATED)
            }
            FILE_OPEN_IF => {
                match Self::openat2_confined(
                    self.root_fd.as_raw_fd(),
                    &rel_cstr,
                    access_flags | (libc::O_CREAT | libc::O_EXCL) as u64,
                    0o644,
                ) {
                    Ok(fd) => (fd, ACTION_CREATED),
                    Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                        match Self::openat2_confined(
                            self.root_fd.as_raw_fd(),
                            &rel_cstr,
                            access_flags,
                            0,
                        ) {
                            Ok(fd) => (fd, ACTION_OPENED),
                            Err(e2)
                                if e2.raw_os_error() == Some(libc::EISDIR) && !want_non_dir =>
                            {
                                let fd = Self::openat2_confined(
                                    self.root_fd.as_raw_fd(),
                                    &rel_cstr,
                                    (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
                                    0,
                                )?;
                                (fd, ACTION_OPENED)
                            }
                            Err(e2) => return Err(e2),
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            FILE_OVERWRITE => {
                let fd = Self::openat2_confined(
                    self.root_fd.as_raw_fd(),
                    &rel_cstr,
                    access_flags | (libc::O_TRUNC as u64),
                    0,
                )?;
                (fd, ACTION_OVERWRITTEN)
            }
            FILE_OVERWRITE_IF | FILE_SUPERSEDE => {
                let existed = Self::openat2_confined(
                    self.root_fd.as_raw_fd(),
                    &rel_cstr,
                    libc::O_RDONLY as u64,
                    0,
                )
                .is_ok();
                let fd = Self::openat2_confined(
                    self.root_fd.as_raw_fd(),
                    &rel_cstr,
                    access_flags | (libc::O_CREAT | libc::O_TRUNC) as u64,
                    0o644,
                )?;
                let act = if !existed {
                    ACTION_CREATED
                } else if create_disposition == FILE_SUPERSEDE {
                    ACTION_SUPERSEDED
                } else {
                    ACTION_OVERWRITTEN
                };
                (fd, act)
            }
            _ => return Err(io::Error::from_raw_os_error(libc::EINVAL)),
        };

        let meta = fstat_meta(fd.as_raw_fd())?;
        if want_non_dir && meta.is_dir {
            return Err(io::Error::from_raw_os_error(libc::EISDIR));
        }
        Ok((fd, meta, action))
    }

    pub fn unlink_path(&self, path: &CanonicalRelPath, is_dir: bool) -> io::Result<()> {
        let (parent_fd, leaf) = self.open_parent_and_leaf(path)?;
        let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
        let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), flags) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn rename_path(
        &self,
        src: &CanonicalRelPath,
        dst: &CanonicalRelPath,
        replace_if_exists: bool,
    ) -> io::Result<()> {
        let (src_parent, src_leaf) = self.open_parent_and_leaf(src)?;
        let (dst_parent, dst_leaf) = self.open_parent_and_leaf(dst)?;
        let flags: libc::c_uint = if replace_if_exists {
            0
        } else {
            libc::RENAME_NOREPLACE
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                src_parent.as_raw_fd(),
                src_leaf.as_ptr(),
                dst_parent.as_raw_fd(),
                dst_leaf.as_ptr(),
                flags,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn statvfs(&self) -> io::Result<FsStats> {
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstatvfs(self.root_fd.as_raw_fd(), &mut st) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let block_size = if st.f_frsize > 0 {
            st.f_frsize as u32
        } else {
            4096
        };
        Ok(FsStats {
            total_blocks: st.f_blocks,
            free_blocks: st.f_bfree,
            avail_blocks: st.f_bavail,
            block_size,
        })
    }
}

pub fn fstat_meta(fd: RawFd) -> io::Result<FileMetadata> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stat_to_meta(&st))
}

fn stat_to_meta(st: &libc::stat) -> FileMetadata {
    let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    let size = if is_dir { 0 } else { st.st_size.max(0) as u64 };
    let alloc = if is_dir {
        0
    } else {
        ((size + 4095) / 4096) * 4096
    };
    let mut attrs = if is_dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_ARCHIVE
    };
    if (st.st_mode & 0o222) == 0 && !is_dir {
        attrs |= FILE_ATTRIBUTE_READONLY;
    }
    let mtime = unix_to_filetime(st.st_mtime, st.st_mtime_nsec);
    let atime = unix_to_filetime(st.st_atime, st.st_atime_nsec);
    let ctime = unix_to_filetime(st.st_ctime, st.st_ctime_nsec);
    FileMetadata {
        creation_time: mtime,
        last_access_time: atime,
        last_write_time: mtime,
        change_time: ctime,
        allocation_size: alloc,
        end_of_file: size,
        file_attributes: attrs,
        inode: st.st_ino,
        nlink: st.st_nlink as u32,
        is_dir,
    }
}

pub fn pread_into(fd: RawFd, offset: u64, dst: &mut [u8]) -> io::Result<usize> {
    let n = unsafe {
        libc::pread(
            fd,
            dst.as_mut_ptr() as *mut libc::c_void,
            dst.len(),
            offset as libc::off_t,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

#[allow(dead_code)]
pub fn pread_at(fd: RawFd, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let n = unsafe {
        libc::pread(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            len,
            offset as libc::off_t,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    Ok(buf)
}

pub fn pwrite_at(fd: RawFd, offset: u64, data: &[u8]) -> io::Result<usize> {
    let n = unsafe {
        libc::pwrite(
            fd,
            data.as_ptr() as *const libc::c_void,
            data.len(),
            offset as libc::off_t,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

pub fn fsync_fd(fd: RawFd) -> io::Result<()> {
    let rc = unsafe { libc::fsync(fd) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn ftruncate_fd(fd: RawFd, len: u64) -> io::Result<()> {
    let rc = unsafe { libc::ftruncate(fd, len as libc::off_t) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn futimens_fd(fd: RawFd, atime_ft: u64, mtime_ft: u64) -> io::Result<()> {
    let ts_a = if atime_ft == 0 || atime_ft == u64::MAX {
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        }
    } else {
        filetime_to_timespec(atime_ft)
    };
    let ts_m = if mtime_ft == 0 || mtime_ft == u64::MAX {
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        }
    } else {
        filetime_to_timespec(mtime_ft)
    };
    let times = [ts_a, ts_m];
    let rc = unsafe { libc::futimens(fd, times.as_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Enumerates entries in an open directory fd without following symlinks.
pub fn list_directory(dir_fd: RawFd) -> io::Result<Vec<DirEntryMeta>> {
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe {
        libc::lseek(dup_fd, 0, libc::SEEK_SET);
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        unsafe { libc::close(dup_fd) };
        return Err(io::Error::last_os_error());
    }

    let mut entries = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        let c_name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let name = match c_name.to_str() {
            Ok(s) => s.to_string(),
            Err(_) => continue,
        };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                dir_fd,
                c_name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            continue;
        }
        // Hide symlinks completely from SMB clients to match RESOLVE_NO_SYMLINKS confinement.
        if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            continue;
        }
        entries.push(DirEntryMeta {
            name,
            meta: stat_to_meta(&st),
        });
    }
    unsafe { libc::closedir(dirp) };
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}
