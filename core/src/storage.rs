use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

use rand_core::{OsRng, RngCore};
use thiserror::Error;

pub const MAX_VAULT_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(unix)]
const LOCK_SH: i32 = 1;
#[cfg(unix)]
const LOCK_EX: i32 = 2;
#[cfg(unix)]
const LOCK_UN: i32 = 8;

#[cfg(unix)]
extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Vault file is not a regular file or exceeds maximum size")]
    InvalidFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub modified: Option<SystemTime>,
    pub len: u64,
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
}

impl FileStamp {
    fn from_metadata(meta: &Metadata) -> Self {
        Self {
            modified: meta.modified().ok(),
            len: meta.len(),
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
        }
    }
}

pub struct VaultFileLock {
    #[cfg(unix)]
    file: File,
}

impl Drop for VaultFileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = flock(self.file.as_raw_fd(), LOCK_UN);
        }
    }
}

pub fn ensure_parent_dir(path: &Path) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder.create(parent)?;
        }
    }
    Ok(())
}

pub fn acquire_lock(path: &Path, exclusive: bool) -> Result<VaultFileLock, StorageError> {
    ensure_parent_dir(path)?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("vault");
    let lock_path = path.with_file_name(format!(".{file_name}.lock"));

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600);
    #[cfg(target_os = "macos")]
    opts.custom_flags(0x0100); // O_NOFOLLOW on macOS

    let file = opts.open(&lock_path)?;

    #[cfg(unix)]
    {
        let op = if exclusive { LOCK_EX } else { LOCK_SH };
        let rc = unsafe { flock(file.as_raw_fd(), op) };
        if rc != 0 {
            return Err(StorageError::Io(std::io::Error::last_os_error()));
        }
        Ok(VaultFileLock { file })
    }
    #[cfg(not(unix))]
    {
        let _ = (file, exclusive);
        Ok(VaultFileLock {})
    }
}

fn lock_epoch_path(vault_path: &Path) -> PathBuf {
    let file_name = vault_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("vault");
    vault_path.with_file_name(format!(".{file_name}.epoch"))
}

pub fn read_lock_epoch(vault_path: &Path) -> u64 {
    let p = lock_epoch_path(vault_path);
    fs::read_to_string(p)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Atomically increments the sibling `.epoch` file so pass-nmh and Safari extensions
/// immediately lock when Pass.app locks (⌘L, sleep, screen lock, idle, or password change).
pub fn bump_lock_epoch(vault_path: &Path) -> Result<u64, StorageError> {
    let _flock = acquire_lock(vault_path, true)?;
    let next = read_lock_epoch(vault_path).saturating_add(1);
    let epoch_path = lock_epoch_path(vault_path);
    let _ = write_atomic_inner(&epoch_path, next.to_string().as_bytes(), false)?;
    Ok(next)
}

pub fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    Some(FileStamp::from_metadata(&meta))
}

pub fn read_file_with_stamp(path: &Path) -> Result<(Vec<u8>, FileStamp), StorageError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "macos")]
    opts.custom_flags(0x0100); // O_NOFOLLOW

    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_VAULT_BYTES {
        return Err(StorageError::InvalidFile);
    }
    let stamp = FileStamp::from_metadata(&meta);

    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_VAULT_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_VAULT_BYTES {
        return Err(StorageError::InvalidFile);
    }
    Ok((bytes, stamp))
}

pub fn write_atomic_with_stamp(path: &Path, bytes: &[u8]) -> Result<FileStamp, StorageError> {
    write_atomic_inner(path, bytes, true)
}

pub fn write_atomic_export(path: &Path, bytes: &[u8]) -> Result<FileStamp, StorageError> {
    write_atomic_inner(path, bytes, false)
}

fn write_atomic_inner(
    path: &Path,
    bytes: &[u8],
    keep_rolling_backup: bool,
) -> Result<FileStamp, StorageError> {
    ensure_parent_dir(path)?;

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("vault");
    let nonce = OsRng.next_u64();
    let pid = std::process::id();
    let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.{nonce:016x}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let stamp_res = (|| -> Result<FileStamp, std::io::Error> {
        let mut file: File = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let meta = file.metadata()?;
        Ok(FileStamp::from_metadata(&meta))
    })();

    let stamp = match stamp_res {
        Ok(s) => s,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(StorageError::Io(err));
        }
    };

    // Keep a rolling .bak copy of the previous valid encrypted vault before replacing it.
    if keep_rolling_backup && path.is_file() {
        let bak_path = path.with_file_name(format!("{file_name}.bak"));
        if let Ok(prev_bytes) = fs::read(path) {
            let _ = write_atomic_inner(&bak_path, &prev_bytes, false);
        }
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Io(err));
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }

    Ok(stamp)
}
