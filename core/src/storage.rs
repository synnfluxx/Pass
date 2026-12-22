use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

use rand_core::{OsRng, RngCore};
use thiserror::Error;

pub const MAX_VAULT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EPOCH_BYTES: u64 = 64;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Vault file is not a regular file or exceeds maximum size")]
    InvalidFile,
    #[error("Insecure file or directory permissions: {0}")]
    InsecurePermissions(String),
    #[error("Missing or invalid lock epoch state")]
    InvalidEpoch,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockEpoch {
    pub counter: u64,
    pub token: u64,
}

impl LockEpoch {
    fn generate(counter: u64) -> Self {
        let mut token = 0u64;
        while token == 0 {
            token = OsRng.next_u64();
        }
        Self {
            counter: counter.max(1),
            token,
        }
    }

    fn encode(self) -> String {
        format!("{}:{:016x}", self.counter, self.token)
    }

    fn parse_strict(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let (c_str, t_str) = trimmed.split_once(':')?;
        if t_str.len() != 16 {
            return None;
        }
        let counter = c_str.parse::<u64>().ok()?;
        let token = u64::from_str_radix(t_str, 16).ok()?;
        if counter == 0 || token == 0 {
            return None;
        }
        Some(Self { counter, token })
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
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn apply_nofollow(opts: &mut OpenOptions) {
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    #[cfg(not(unix))]
    let _ = opts;
}

fn validate_file_owner_and_mode(meta: &Metadata, label: &str) -> Result<(), StorageError> {
    if !meta.is_file() {
        return Err(StorageError::InvalidFile);
    }
    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(StorageError::InsecurePermissions(format!(
                "{label} is not owned by current user"
            )));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(StorageError::InsecurePermissions(format!(
                "{label} permissions are too permissive (expected 0600)"
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = label;
    Ok(())
}

/// Ensures `dir` exists and is strictly private (non-symlink, owned by current user, 0700).
/// On Android this creates `noBackupFilesDir/pass/` with mode 0700 instead of relying on
/// `filesDir` (which may have group permissions like 0771).
pub fn ensure_private_dir(dir: &Path) -> Result<(), StorageError> {
    ensure_dir_inner(dir, true)
}

/// Ensures the vault's parent directory exists and is strictly private (non-symlink, owned by current user, 0700).
pub fn ensure_parent_dir(path: &Path) -> Result<(), StorageError> {
    ensure_parent_dir_inner(path, true)
}

fn ensure_parent_dir_inner(path: &Path, strict_private: bool) -> Result<(), StorageError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    ensure_dir_inner(parent, strict_private)
}

fn validate_dir_metadata(meta: &Metadata, strict_private: bool) -> Result<(), StorageError> {
    if meta.file_type().is_symlink() {
        return Err(StorageError::InsecurePermissions(
            "Parent directory must not be a symlink".into(),
        ));
    }
    if !meta.is_dir() {
        return Err(StorageError::InvalidFile);
    }
    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        let mode = meta.mode();
        if strict_private {
            if meta.uid() != euid {
                return Err(StorageError::InsecurePermissions(
                    "Vault directory is not owned by current user".into(),
                ));
            }
            if (mode & 0o077) != 0 {
                return Err(StorageError::InsecurePermissions(
                    "Vault directory permissions are too permissive (expected 0700)".into(),
                ));
            }
        } else if (mode & 0o002) != 0 && (mode & 0o1000) == 0 {
            return Err(StorageError::InsecurePermissions(
                "Export directory is world-writable without sticky bit".into(),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = strict_private;
    Ok(())
}

fn ensure_dir_inner(dir: &Path, strict_private: bool) -> Result<(), StorageError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }

    match fs::symlink_metadata(dir) {
        Ok(meta) => validate_dir_metadata(&meta, strict_private),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder.create(dir)?;
            let meta = fs::symlink_metadata(dir)?;
            validate_dir_metadata(&meta, strict_private)
        }
        Err(err) => Err(StorageError::Io(err)),
    }
}

pub fn acquire_lock(path: &Path, exclusive: bool) -> Result<VaultFileLock, StorageError> {
    ensure_parent_dir(path)?;
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("vault");
    let lock_path = path.with_file_name(format!(".{file_name}.lock"));

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600);
    apply_nofollow(&mut opts);

    let file = opts.open(&lock_path)?;
    let meta = file.metadata()?;
    validate_file_owner_and_mode(&meta, "Vault lock file")?;

    #[cfg(unix)]
    {
        let op = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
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

fn read_epoch_raw(vault_path: &Path) -> Result<String, StorageError> {
    ensure_parent_dir(vault_path)?;
    let p = lock_epoch_path(vault_path);
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_nofollow(&mut opts);

    let file = opts.open(&p)?;
    let meta = file.metadata()?;
    validate_file_owner_and_mode(&meta, "Lock epoch file")?;
    if meta.len() > MAX_EPOCH_BYTES {
        return Err(StorageError::InvalidEpoch);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_EPOCH_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_EPOCH_BYTES {
        return Err(StorageError::InvalidEpoch);
    }
    String::from_utf8(bytes).map_err(|_| StorageError::InvalidEpoch)
}

/// Strictly reads the authenticated lock epoch file (`<counter>:<16-hex-token>`).
/// Fails closed if the file is missing, symlinked, has unsafe permissions, or is corrupted.
pub fn read_lock_epoch_strict(vault_path: &Path) -> Result<LockEpoch, StorageError> {
    let raw = read_epoch_raw(vault_path)?;
    LockEpoch::parse_strict(&raw).ok_or(StorageError::InvalidEpoch)
}

/// Ensures `.epoch` exists and uses the strict `<counter>:<token>` format.
/// Called when creating or opening a vault; migrates legacy integer-only `.epoch` files seamlessly.
pub fn ensure_lock_epoch_initialized_locked(vault_path: &Path) -> Result<LockEpoch, StorageError> {
    match read_epoch_raw(vault_path) {
        Ok(raw) => {
            if let Some(strict) = LockEpoch::parse_strict(&raw) {
                return Ok(strict);
            }
            // Upgrade legacy integer-only `.epoch` files from earlier versions while holding LOCK_EX.
            if let Ok(legacy_counter) = raw.trim().parse::<u64>() {
                let upgraded = LockEpoch::generate(legacy_counter.max(1));
                let epoch_path = lock_epoch_path(vault_path);
                let _ = write_atomic_inner(&epoch_path, upgraded.encode().as_bytes(), true)?;
                return Ok(upgraded);
            }
            Err(StorageError::InvalidEpoch)
        }
        Err(StorageError::Io(ref io_err)) if io_err.kind() == ErrorKind::NotFound => {
            let initial = LockEpoch::generate(1);
            let epoch_path = lock_epoch_path(vault_path);
            let _ = write_atomic_inner(&epoch_path, initial.encode().as_bytes(), true)?;
            Ok(initial)
        }
        Err(other) => Err(other),
    }
}

/// Atomically increments the sibling `.epoch` file while caller holds `LOCK_EX`.
pub fn bump_lock_epoch_locked(vault_path: &Path) -> Result<LockEpoch, StorageError> {
    let base_counter = match read_epoch_raw(vault_path) {
        Ok(raw) => LockEpoch::parse_strict(&raw)
            .map(|e| e.counter)
            .or_else(|| raw.trim().parse::<u64>().ok())
            .unwrap_or(1),
        Err(StorageError::Io(ref io_err)) if io_err.kind() == ErrorKind::NotFound => 1,
        Err(other) => return Err(other),
    };
    let next = LockEpoch::generate(base_counter.saturating_add(1));
    let epoch_path = lock_epoch_path(vault_path);
    let _ = write_atomic_inner(&epoch_path, next.encode().as_bytes(), true)?;
    Ok(next)
}

/// Acquires `LOCK_EX` and atomically increments the sibling `.epoch` file so Pass.app, pass-nmh,
/// and Safari extensions immediately lock across processes.
pub fn bump_lock_epoch(vault_path: &Path) -> Result<LockEpoch, StorageError> {
    let _flock = acquire_lock(vault_path, true)?;
    bump_lock_epoch_locked(vault_path)
}

pub fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    if validate_file_owner_and_mode(&meta, "Vault file").is_err() {
        return None;
    }
    Some(FileStamp::from_metadata(&meta))
}

pub fn read_file_with_stamp(path: &Path) -> Result<(Vec<u8>, FileStamp), StorageError> {
    ensure_parent_dir(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_nofollow(&mut opts);

    let file = opts.open(path)?;
    let meta = file.metadata()?;
    validate_file_owner_and_mode(&meta, "Vault file")?;
    if meta.len() > MAX_VAULT_BYTES {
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
    let stamp = write_atomic_inner(path, bytes, true)?;
    remove_legacy_backup_if_present(path);
    Ok(stamp)
}

pub fn write_atomic_export(path: &Path, bytes: &[u8]) -> Result<FileStamp, StorageError> {
    write_atomic_inner(path, bytes, false)
}

/// Removes any legacy `<vault>.bak` file left by older versions so rotated keys/passwords
/// never remain on disk as an automatic rolling copy.
pub fn remove_legacy_backup_if_present(path: &Path) {
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("vault");
    let bak_path = path.with_file_name(format!("{file_name}.bak"));
    if let Ok(meta) = fs::symlink_metadata(&bak_path) {
        if meta.file_type().is_file() || meta.file_type().is_symlink() {
            let _ = fs::remove_file(&bak_path);
        }
    }
}

fn ensure_not_symlink(path: &Path, label: &str) -> Result<(), StorageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StorageError::InsecurePermissions(format!(
                    "{label} must not be a symlink"
                )));
            }
            if !meta.is_file() {
                return Err(StorageError::InvalidFile);
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StorageError::Io(err)),
    }
}

fn write_atomic_inner(
    path: &Path,
    bytes: &[u8],
    strict_private_dir: bool,
) -> Result<FileStamp, StorageError> {
    ensure_parent_dir_inner(path, strict_private_dir)?;
    ensure_not_symlink(path, "Target file")?;

    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("vault");
    let nonce = OsRng.next_u64();
    let pid = std::process::id();
    let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.{nonce:016x}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    apply_nofollow(&mut opts);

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
