pub mod crypto;
pub mod generator;
pub mod import_csv;
pub mod models;
pub mod passkey;
pub mod storage;
pub mod strength;
pub mod totp;

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{KdfParams, KEY_LEN, MAX_MASTER_PASSWORD_BYTES};
use crate::import_csv::ImportSummary;
use crate::models::{
    EntryDraft, EntrySecret, EntrySummary, MergeRemoteResult, PasskeyAssertion, PasskeyCreation,
    PasskeySummary, PasswordOptions, PasswordStrength, TotpCode, VaultEntry, VaultPayload,
};
use crate::storage::{FileStamp, LockEpoch};

uniffi::setup_scaffolding!();

pub const TOMBSTONE_TTL_SECS: i64 = 90 * 86400;

#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum PassError {
    #[error("Vault file not found")]
    NotFound,
    #[error("Vault or credential already exists")]
    AlreadyExists,
    #[error("Invalid master password or corrupted vault")]
    InvalidPassword,
    #[error("Weak master password: {0}")]
    WeakPassword(String),
    #[error("Vault is locked")]
    Locked,
    #[error("Entry not found")]
    EntryNotFound,
    #[error("Vault ID mismatch")]
    VaultMismatch,
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("Invalid TOTP secret: {0}")]
    InvalidTotp(String),
    #[error("Passkey error: {0}")]
    Passkey(String),
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    #[error("Remote key epoch is older than or equal to local key epoch")]
    KeyEpochMismatch,
}

struct UnlockedState {
    key: Zeroizing<[u8; KEY_LEN]>,
    kdf: KdfParams,
    payload: VaultPayload,
    disk_stamp: Option<FileStamp>,
    opened_lock_epoch: LockEpoch,
}

#[derive(uniffi::Object)]
pub struct VaultHandle {
    path: PathBuf,
    state: Mutex<Option<UnlockedState>>,
}

#[uniffi::export]
impl VaultHandle {
    #[uniffi::constructor]
    pub fn create(path: String, master_password: String) -> Result<Self, PassError> {
        let master_password = Zeroizing::new(master_password);
        if master_password.len() > MAX_MASTER_PASSWORD_BYTES {
            return Err(PassError::InvalidInput(
                "Master password exceeds maximum length".into(),
            ));
        }
        strength::validate_master_password(&master_password).map_err(PassError::WeakPassword)?;

        let path_buf = PathBuf::from(&path);
        let _flock = storage::acquire_lock(&path_buf, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        if std::fs::symlink_metadata(&path_buf).is_ok() {
            return Err(PassError::AlreadyExists);
        }

        let kdf = KdfParams::generate_default();
        let key = crypto::derive_key(&master_password, &kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;

        let payload = VaultPayload::new();
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|e| PassError::Serialization(e.to_string()))?,
        );
        let encrypted = crypto::encrypt_vault(&plaintext, &key, &kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
        let stamp = storage::write_atomic_with_stamp(&path_buf, &encrypted)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        let epoch = storage::ensure_lock_epoch_initialized_locked(&path_buf)
            .map_err(|e| PassError::Storage(e.to_string()))?;

        Ok(Self {
            path: path_buf,
            state: Mutex::new(Some(UnlockedState {
                key,
                kdf,
                payload,
                disk_stamp: Some(stamp),
                opened_lock_epoch: epoch,
            })),
        })
    }

    #[uniffi::constructor]
    pub fn open_with_password(path: String, master_password: String) -> Result<Self, PassError> {
        let master_password = Zeroizing::new(master_password);
        if master_password.len() > MAX_MASTER_PASSWORD_BYTES {
            return Err(PassError::InvalidPassword);
        }
        let path_buf = PathBuf::from(&path);
        let (raw, stamp, epoch) = Self::read_vault_and_epoch(&path_buf)?;
        let (kdf, _) = crypto::parse_header(&raw).map_err(|_| PassError::InvalidPassword)?;
        let key = crypto::derive_key(&master_password, &kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
        Self::decrypt_and_build(path_buf, &raw, key, kdf, Some(stamp), epoch)
    }

    #[uniffi::constructor]
    pub fn open_with_key(path: String, raw_key: Vec<u8>) -> Result<Self, PassError> {
        let raw_key = Zeroizing::new(raw_key);
        let path_buf = PathBuf::from(&path);
        if raw_key.len() != KEY_LEN {
            return Err(PassError::InvalidPassword);
        }
        let (raw, stamp, epoch) = Self::read_vault_and_epoch(&path_buf)?;
        let (kdf, _) = crypto::parse_header(&raw).map_err(|_| PassError::InvalidPassword)?;

        let mut key_arr = Zeroizing::new([0u8; KEY_LEN]);
        key_arr.copy_from_slice(&raw_key);
        Self::decrypt_and_build(path_buf, &raw, key_arr, kdf, Some(stamp), epoch)
    }

    /// Imports and validates a remote encrypted vault on a new device, creates the private
    /// vault directory (0700) via core, writes the vault atomically (0600), and opens it.
    #[uniffi::constructor]
    pub fn import_remote_vault(
        path: String,
        remote_bytes: Vec<u8>,
        master_password: String,
    ) -> Result<Self, PassError> {
        let master_password = Zeroizing::new(master_password);
        if master_password.len() > MAX_MASTER_PASSWORD_BYTES {
            return Err(PassError::InvalidPassword);
        }
        if remote_bytes.len() as u64 > storage::MAX_VAULT_BYTES {
            return Err(PassError::InvalidInput(
                "Remote vault exceeds maximum allowed size".into(),
            ));
        }

        // Validate header, derive key, decrypt, and decode before touching the filesystem.
        let (kdf, _) =
            crypto::parse_header(&remote_bytes).map_err(|_| PassError::InvalidPassword)?;
        let key = crypto::derive_key(&master_password, &kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
        let plaintext =
            crypto::decrypt_vault(&remote_bytes, &key).map_err(|_| PassError::InvalidPassword)?;
        let payload = Self::decode_vault_payload(&plaintext)?;

        let path_buf = PathBuf::from(&path);
        let _flock = storage::acquire_lock(&path_buf, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        if std::fs::symlink_metadata(&path_buf).is_ok() {
            return Err(PassError::AlreadyExists);
        }

        let stamp = storage::write_atomic_with_stamp(&path_buf, &remote_bytes)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        let epoch = storage::ensure_lock_epoch_initialized_locked(&path_buf)
            .map_err(|e| PassError::Storage(e.to_string()))?;

        Ok(Self {
            path: path_buf,
            state: Mutex::new(Some(UnlockedState {
                key,
                kdf,
                payload,
                disk_stamp: Some(stamp),
                opened_lock_epoch: epoch,
            })),
        })
    }

    pub fn get_key_epoch(&self) -> Result<u64, PassError> {
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;
        Ok(st.payload.key_epoch)
    }

    pub fn get_vault_id(&self) -> Result<String, PassError> {
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;
        Ok(st.payload.vault_id.clone())
    }

    /// Re-encrypts the vault with a brand new Argon2id salt/params and master password,
    /// increments `key_epoch`, and bumps the global lock epoch atomically under LOCK_EX
    /// so companion processes immediately lock.
    pub fn change_master_password(
        &self,
        current_password: String,
        new_password: String,
    ) -> Result<(), PassError> {
        let current_password = Zeroizing::new(current_password);
        let new_password = Zeroizing::new(new_password);
        if current_password.len() > MAX_MASTER_PASSWORD_BYTES {
            return Err(PassError::InvalidPassword);
        }
        if new_password.len() > MAX_MASTER_PASSWORD_BYTES {
            return Err(PassError::InvalidInput(
                "Master password exceeds maximum length".into(),
            ));
        }
        strength::validate_master_password(&new_password).map_err(PassError::WeakPassword)?;

        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        // Verify current_password matches the active derived key (constant-time comparison).
        let check_key = crypto::derive_key(&current_password, &st.kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
        if !ct_eq(&*check_key, &*st.key) {
            return Err(PassError::InvalidPassword);
        }

        let new_kdf = KdfParams::generate_default();
        let new_key = crypto::derive_key(&new_password, &new_kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;

        let prev_epoch = st.payload.key_epoch;
        st.payload.key_epoch = prev_epoch.saturating_add(1);
        let plaintext = Zeroizing::new(serde_json::to_vec(&st.payload).map_err(|e| {
            st.payload.key_epoch = prev_epoch;
            PassError::Serialization(e.to_string())
        })?);
        let encrypted = crypto::encrypt_vault(&plaintext, &new_key, &new_kdf).map_err(|e| {
            st.payload.key_epoch = prev_epoch;
            PassError::Crypto(e.to_string())
        })?;
        let stamp = storage::write_atomic_with_stamp(&self.path, &encrypted).map_err(|e| {
            st.payload.key_epoch = prev_epoch;
            PassError::Storage(e.to_string())
        })?;

        st.key = new_key;
        st.kdf = new_kdf;
        st.disk_stamp = Some(stamp);

        match storage::bump_lock_epoch_locked(&self.path) {
            Ok(new_epoch) => {
                st.opened_lock_epoch = new_epoch;
                Ok(())
            }
            Err(e) => {
                *guard = None;
                Err(PassError::Storage(e.to_string()))
            }
        }
    }

    /// Returns freshly encrypted `.passvault` bytes in memory without touching temporary files.
    pub fn export_encrypted_bytes(&self) -> Result<Vec<u8>, PassError> {
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;
        Self::encrypt_state_bytes(st)
    }

    /// Exports an atomic, freshly encrypted `.passvault` backup to `dest_path` (mode 0600).
    pub fn export_encrypted_backup(&self, dest_path: String) -> Result<(), PassError> {
        let encrypted = self.export_encrypted_bytes()?;
        storage::write_atomic_export(&PathBuf::from(dest_path), &encrypted)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Exports active entries as JSON to `dest_path` after verifying `current_password`.
    pub fn export_json_backup(
        &self,
        current_password: String,
        dest_path: String,
    ) -> Result<(), PassError> {
        let current_password = Zeroizing::new(current_password);
        if current_password.len() > MAX_MASTER_PASSWORD_BYTES {
            return Err(PassError::InvalidPassword);
        }
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;

        let check_key = crypto::derive_key(&current_password, &st.kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
        if !ct_eq(&*check_key, &*st.key) {
            return Err(PassError::InvalidPassword);
        }

        #[derive(serde::Serialize)]
        struct JsonExportRef<'a> {
            vault_id: &'a str,
            exported_at: i64,
            entries: Vec<&'a VaultEntry>,
            passkeys: Vec<PasskeySummary>,
        }

        let active_entries: Vec<&VaultEntry> = st
            .payload
            .entries
            .iter()
            .filter(|e| e.deleted_at.is_none())
            .collect();
        let export = JsonExportRef {
            vault_id: &st.payload.vault_id,
            exported_at: now_unix(),
            entries: active_entries,
            passkeys: st.payload.active_passkeys(),
        };
        let json_bytes = Zeroizing::new(
            serde_json::to_vec_pretty(&export)
                .map_err(|e| PassError::Serialization(e.to_string()))?,
        );
        storage::write_atomic_export(&PathBuf::from(dest_path), &json_bytes)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Narrow, password-verified key export solely for hardware Keychain Touch ID enrollment.
    pub fn export_key_for_keychain(&self, current_password: String) -> Result<Vec<u8>, PassError> {
        let current_password = Zeroizing::new(current_password);
        if current_password.len() > MAX_MASTER_PASSWORD_BYTES {
            return Err(PassError::InvalidPassword);
        }
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;
        let check_key = crypto::derive_key(&current_password, &st.kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
        if !ct_eq(&*check_key, &*st.key) {
            return Err(PassError::InvalidPassword);
        }
        Ok(st.key.to_vec())
    }

    pub fn lock(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    /// Locks this handle AND atomically rotates the global lock epoch file so Pass.app, pass-nmh,
    /// and Safari immediately lock too. Propagates any epoch write error after locking local state.
    pub fn lock_all_sessions(&self) -> Result<(), PassError> {
        self.lock();
        storage::bump_lock_epoch(&self.path).map_err(|e| PassError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_unlocked(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::require_unlocked_checked(&self.path, &mut guard).is_ok()
    }

    pub fn sync_from_disk(&self) -> Result<bool, PassError> {
        let mut guard = self.lock_state()?;
        Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = match storage::acquire_lock(&self.path, false) {
            Ok(f) => f,
            Err(_) => {
                *guard = None;
                return Err(PassError::Locked);
            }
        };
        let st = guard.as_mut().ok_or(PassError::Locked)?;
        match self.merge_disk_if_changed_locked(st) {
            Ok(changed) => Ok(changed),
            Err(_) => {
                *guard = None;
                Err(PassError::Locked)
            }
        }
    }

    pub fn list_entry_summaries(&self, query: String) -> Result<Vec<EntrySummary>, PassError> {
        let q = query.trim().to_lowercase();
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;

        let mut summaries: Vec<EntrySummary> = st
            .payload
            .entries
            .iter()
            .filter(|e| {
                e.deleted_at.is_none()
                    && (q.is_empty()
                        || contains_ignore_case(&e.title, &q)
                        || contains_ignore_case(&e.subtitle, &q)
                        || contains_ignore_case(&e.username, &q)
                        || contains_ignore_case(&e.website, &q)
                        || e.extra_websites.iter().any(|w| contains_ignore_case(w, &q))
                        || contains_ignore_case(&e.category, &q)
                        || contains_ignore_case(&e.folder, &q))
            })
            .map(EntrySummary::from)
            .collect();
        summaries.sort_by_cached_key(|e| e.title.to_lowercase());
        Ok(summaries)
    }

    pub fn get_entry_summary(&self, id: String) -> Result<EntrySummary, PassError> {
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;
        st.payload
            .entries
            .iter()
            .find(|e| e.id == id && e.deleted_at.is_none())
            .map(EntrySummary::from)
            .ok_or(PassError::EntryNotFound)
    }

    pub fn get_entry(&self, id: String) -> Result<VaultEntry, PassError> {
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;
        st.payload
            .entries
            .iter()
            .find(|e| e.id == id && e.deleted_at.is_none())
            .cloned()
            .ok_or(PassError::EntryNotFound)
    }

    pub fn get_entry_secret(&self, id: String) -> Result<EntrySecret, PassError> {
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;
        st.payload
            .entries
            .iter()
            .find(|e| e.id == id && e.deleted_at.is_none())
            .map(EntrySecret::from)
            .ok_or(PassError::EntryNotFound)
    }

    pub fn get_entry_totp(&self, id: String) -> Result<TotpCode, PassError> {
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;
        let entry = st
            .payload
            .entries
            .iter()
            .find(|e| e.id == id && e.deleted_at.is_none())
            .ok_or(PassError::EntryNotFound)?;
        let secret = entry.totp_secret.trim();
        if secret.is_empty() {
            return Err(PassError::InvalidTotp("No 2FA configured for entry".into()));
        }
        totp::generate_totp_now(secret).map_err(PassError::InvalidTotp)
    }

    pub fn move_entry_to_folder(
        &self,
        id: String,
        folder: String,
    ) -> Result<EntrySummary, PassError> {
        let folder_norm = models::normalize_folder_path(&folder);
        if folder_norm.contains('\0') {
            return Err(PassError::InvalidInput(
                "Folder path contains an invalid NUL byte".into(),
            ));
        }
        if folder_norm.chars().count() > models::MAX_FOLDER_CHARS {
            return Err(PassError::InvalidInput("Folder path is too long".into()));
        }
        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let idx = st
            .payload
            .entries
            .iter()
            .position(|e| e.id == id && e.deleted_at.is_none())
            .ok_or(PassError::EntryNotFound)?;

        let current_norm = models::normalize_folder_path(&st.payload.entries[idx].folder);
        if current_norm.eq_ignore_ascii_case(&folder_norm)
            && st.payload.entries[idx].folder == folder_norm
        {
            return Ok(EntrySummary::from(&st.payload.entries[idx]));
        }

        let prev_folders = st.payload.folders.clone();
        let prev_folder_records = st.payload.folder_records.clone();
        let prev_folder = st.payload.entries[idx].folder.clone();
        let prev_updated = st.payload.entries[idx].updated_at;
        let prev_rev = st.payload.entries[idx].revision;

        let now = now_unix();
        if !folder_norm.is_empty() {
            st.payload.ensure_folder_at(&folder_norm, now);
        }
        {
            let entry = &mut st.payload.entries[idx];
            entry.folder = folder_norm;
            entry.updated_at = now.max(entry.updated_at);
            entry.revision = entry.revision.saturating_add(1);
        }

        if let Err(err) = self.write_state_locked(st) {
            st.payload.entries[idx].folder = prev_folder;
            st.payload.entries[idx].updated_at = prev_updated;
            st.payload.entries[idx].revision = prev_rev;
            st.payload.folders = prev_folders;
            st.payload.folder_records = prev_folder_records;
            return Err(err);
        }
        Ok(EntrySummary::from(&st.payload.entries[idx]))
    }

    pub fn find_entry_by_credentials(
        &self,
        username: String,
        password: String,
        excluding_id: Option<String>,
    ) -> Result<Option<EntrySummary>, PassError> {
        let password = Zeroizing::new(password);
        if password.is_empty() {
            return Ok(None);
        }
        let user_trim = username.trim().to_lowercase();
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;

        let matched = st.payload.entries.iter().find(|entry| {
            if entry.deleted_at.is_some() {
                return false;
            }
            if excluding_id.as_deref() == Some(entry.id.as_str()) {
                return false;
            }
            if !ct_eq(entry.password.as_bytes(), password.as_bytes()) {
                return false;
            }
            if !user_trim.is_empty() {
                entry.username.trim().to_lowercase() == user_trim
            } else {
                password.chars().count() >= 6
            }
        });
        Ok(matched.map(EntrySummary::from))
    }

    pub fn add_entry(&self, mut draft: EntryDraft) -> Result<VaultEntry, PassError> {
        models::validate_entry_draft(&draft).map_err(PassError::InvalidInput)?;
        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let now = now_unix();
        let folder_name = models::normalize_folder_path(&draft.folder);
        let (website, extra_websites) =
            models::normalize_websites(&draft.website, &draft.extra_websites);
        let entry = VaultEntry {
            id: uuid::Uuid::new_v4().to_string(),
            title: draft.title.trim().to_string(),
            subtitle: draft.subtitle.trim().to_string(),
            category: draft.category.trim().to_string(),
            folder: folder_name.clone(),
            username: draft.username.trim().to_string(),
            password: std::mem::take(&mut draft.password),
            website,
            extra_websites,
            totp_secret: draft.totp_secret.trim().to_string(),
            notes: std::mem::take(&mut draft.notes),
            created_at: now,
            updated_at: now,
            deleted_at: None,
            revision: 1,
        };
        draft.zeroize_all();

        let prev_folders = st.payload.folders.clone();
        let prev_folder_records = st.payload.folder_records.clone();
        if !folder_name.is_empty() {
            st.payload.ensure_folder_at(&folder_name, now);
        }
        st.payload.entries.push(entry.clone());
        if let Err(err) = self.write_state_locked(st) {
            if let Some(mut popped) = st.payload.entries.pop() {
                popped.zeroize_all();
            }
            st.payload.folders = prev_folders;
            st.payload.folder_records = prev_folder_records;
            return Err(err);
        }
        Ok(entry)
    }

    pub fn update_entry(&self, id: String, mut draft: EntryDraft) -> Result<VaultEntry, PassError> {
        models::validate_entry_draft(&draft).map_err(PassError::InvalidInput)?;
        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let idx = st
            .payload
            .entries
            .iter()
            .position(|e| e.id == id && e.deleted_at.is_none())
            .ok_or(PassError::EntryNotFound)?;

        let mut backup = st.payload.entries[idx].clone();
        let prev_folders = st.payload.folders.clone();
        let prev_folder_records = st.payload.folder_records.clone();
        let folder_name = models::normalize_folder_path(&draft.folder);
        let (website, extra_websites) =
            models::normalize_websites(&draft.website, &draft.extra_websites);
        let now = now_unix();
        {
            let entry = &mut st.payload.entries[idx];
            entry.password.zeroize();
            entry.totp_secret.zeroize();
            entry.notes.zeroize();
            entry.title = draft.title.trim().to_string();
            entry.subtitle = draft.subtitle.trim().to_string();
            entry.category = draft.category.trim().to_string();
            entry.folder = folder_name.clone();
            entry.username = draft.username.trim().to_string();
            entry.password = std::mem::take(&mut draft.password);
            entry.website = website;
            entry.extra_websites = extra_websites;
            entry.totp_secret = draft.totp_secret.trim().to_string();
            entry.notes = std::mem::take(&mut draft.notes);
            entry.updated_at = now.max(entry.updated_at);
            entry.revision = entry.revision.saturating_add(1);
        }
        draft.zeroize_all();
        if !folder_name.is_empty() {
            st.payload.ensure_folder_at(&folder_name, now);
        }

        if let Err(err) = self.write_state_locked(st) {
            st.payload.entries[idx].zeroize_all();
            st.payload.entries[idx] = backup;
            st.payload.folders = prev_folders;
            st.payload.folder_records = prev_folder_records;
            return Err(err);
        }
        backup.zeroize_all();
        Ok(st.payload.entries[idx].clone())
    }

    pub fn delete_entry(&self, id: String) -> Result<(), PassError> {
        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let idx = st
            .payload
            .entries
            .iter()
            .position(|e| e.id == id && e.deleted_at.is_none())
            .ok_or(PassError::EntryNotFound)?;

        let mut backup = st.payload.entries[idx].clone();
        {
            let entry = &mut st.payload.entries[idx];
            let now = now_unix().max(entry.updated_at);
            let saved_id = entry.id.clone();
            entry.zeroize_all();
            entry.id = saved_id;
            entry.deleted_at = Some(now);
            entry.updated_at = now;
            entry.revision = entry.revision.saturating_add(1);
        }

        if let Err(err) = self.write_state_locked(st) {
            st.payload.entries[idx] = backup;
            return Err(err);
        }
        backup.zeroize_all();
        Ok(())
    }

    pub fn add_websites_to_entry(
        &self,
        id: String,
        websites: Vec<String>,
    ) -> Result<VaultEntry, PassError> {
        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let idx = st
            .payload
            .entries
            .iter()
            .position(|e| e.id == id && e.deleted_at.is_none())
            .ok_or(PassError::EntryNotFound)?;

        let mut combined = st.payload.entries[idx].extra_websites.clone();
        combined.extend(websites);
        let (new_primary, new_extras) =
            models::normalize_websites(&st.payload.entries[idx].website, &combined);
        models::validate_websites(&new_primary, &new_extras).map_err(PassError::InvalidInput)?;

        if new_primary == st.payload.entries[idx].website
            && new_extras == st.payload.entries[idx].extra_websites
        {
            return Ok(st.payload.entries[idx].clone());
        }

        let mut backup = st.payload.entries[idx].clone();
        {
            let entry = &mut st.payload.entries[idx];
            entry.website = new_primary;
            entry.extra_websites = new_extras;
            entry.updated_at = now_unix().max(entry.updated_at);
            entry.revision = entry.revision.saturating_add(1);
        }

        if let Err(err) = self.write_state_locked(st) {
            st.payload.entries[idx].zeroize_all();
            st.payload.entries[idx] = backup;
            return Err(err);
        }
        backup.zeroize_all();
        Ok(st.payload.entries[idx].clone())
    }

    pub fn list_folders(&self) -> Result<Vec<String>, PassError> {
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;
        Ok(st.payload.all_folders())
    }

    pub fn create_folder(&self, name: String) -> Result<String, PassError> {
        let normalized = models::normalize_folder_path(&name);
        if normalized.is_empty() {
            return Err(PassError::InvalidInput(
                "Folder name cannot be empty".into(),
            ));
        }
        if normalized.contains('\0') {
            return Err(PassError::InvalidInput(
                "Folder name contains invalid characters".into(),
            ));
        }
        if normalized.chars().count() > models::MAX_FOLDER_CHARS {
            return Err(PassError::InvalidInput("Folder path is too long".into()));
        }

        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let prev_folders = st.payload.folders.clone();
        let prev_folder_records = st.payload.folder_records.clone();
        let created = st
            .payload
            .ensure_folder_at(&normalized, now_unix())
            .ok_or_else(|| PassError::InvalidInput("Folder name cannot be empty".into()))?;

        if st.payload.folders != prev_folders || st.payload.folder_records != prev_folder_records {
            if let Err(err) = self.write_state_locked(st) {
                st.payload.folders = prev_folders;
                st.payload.folder_records = prev_folder_records;
                return Err(err);
            }
        }
        Ok(created)
    }

    pub fn rename_folder(&self, old_name: String, new_name: String) -> Result<String, PassError> {
        let old_norm = models::normalize_folder_path(&old_name);
        let new_norm = models::normalize_folder_path(&new_name);
        if old_norm.is_empty() || new_norm.is_empty() {
            return Err(PassError::InvalidInput(
                "Folder name cannot be empty".into(),
            ));
        }
        if new_norm.contains('\0') {
            return Err(PassError::InvalidInput(
                "Folder name contains invalid characters".into(),
            ));
        }
        if new_norm.chars().count() > models::MAX_FOLDER_CHARS {
            return Err(PassError::InvalidInput("Folder path is too long".into()));
        }
        if old_norm.to_lowercase() != new_norm.to_lowercase()
            && models::folder_descendant_suffix(&new_norm, &old_norm).is_some()
        {
            return Err(PassError::InvalidInput(
                "Cannot move a folder inside itself".into(),
            ));
        }

        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let prev_folders = st.payload.folders.clone();
        let prev_folder_records = st.payload.folder_records.clone();
        let prev_entries = st.payload.entries.clone();

        let now = now_unix();
        st.payload.rename_folder_at(&old_norm, &new_norm, now);

        for entry in &mut st.payload.entries {
            if entry.deleted_at.is_none() {
                let norm = models::normalize_folder_path(&entry.folder);
                if let Some(rest) = models::folder_descendant_suffix(&norm, &old_norm) {
                    entry.folder = if rest.is_empty() {
                        new_norm.clone()
                    } else {
                        format!("{new_norm}/{rest}")
                    };
                    entry.updated_at = now.max(entry.updated_at);
                    entry.revision = entry.revision.saturating_add(1);
                }
            }
        }

        if let Err(err) = self.write_state_locked(st) {
            st.payload.folders = prev_folders;
            st.payload.folder_records = prev_folder_records;
            st.payload.entries = prev_entries;
            return Err(err);
        }
        Ok(new_norm)
    }

    pub fn move_folder(
        &self,
        source_path: String,
        target_parent: String,
    ) -> Result<String, PassError> {
        let src_norm = models::normalize_folder_path(&source_path);
        let parent_norm = models::normalize_folder_path(&target_parent);
        if src_norm.is_empty() {
            return Err(PassError::InvalidInput(
                "Source folder cannot be empty".into(),
            ));
        }
        let leaf = src_norm.rsplit('/').next().unwrap_or(&src_norm);
        let dest_norm = if parent_norm.is_empty() {
            leaf.to_string()
        } else {
            format!("{parent_norm}/{leaf}")
        };
        if dest_norm.to_lowercase() == src_norm.to_lowercase() {
            return Ok(src_norm);
        }
        if models::folder_descendant_suffix(&dest_norm, &src_norm).is_some() {
            return Err(PassError::InvalidInput(
                "Cannot move a folder inside itself".into(),
            ));
        }
        self.rename_folder(src_norm, dest_norm)
    }

    pub fn delete_folder(&self, name: String) -> Result<(), PassError> {
        let target_norm = models::normalize_folder_path(&name);
        if target_norm.is_empty() {
            return Ok(());
        }
        let parent = target_norm
            .rsplit_once('/')
            .map(|(p, _)| p.to_string())
            .unwrap_or_default();

        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let prev_folders = st.payload.folders.clone();
        let prev_folder_records = st.payload.folder_records.clone();
        let prev_entries = st.payload.entries.clone();

        let now = now_unix();
        st.payload.delete_folder_at(&target_norm, now);

        for entry in &mut st.payload.entries {
            if entry.deleted_at.is_none() {
                let norm = models::normalize_folder_path(&entry.folder);
                if models::folder_descendant_suffix(&norm, &target_norm).is_some() {
                    entry.folder = parent.clone();
                    entry.updated_at = now.max(entry.updated_at);
                    entry.revision = entry.revision.saturating_add(1);
                }
            }
        }

        if let Err(err) = self.write_state_locked(st) {
            st.payload.folders = prev_folders;
            st.payload.folder_records = prev_folder_records;
            st.payload.entries = prev_entries;
            return Err(err);
        }
        Ok(())
    }

    pub fn import_apple_passwords_csv(
        &self,
        mut csv_content: String,
        target_folder: String,
    ) -> Result<ImportSummary, PassError> {
        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let prev_entries = st.payload.entries.clone();
        let prev_folders = st.payload.folders.clone();
        let prev_folder_records = st.payload.folder_records.clone();
        let res = import_csv::import_apple_csv_into_payload(
            &mut st.payload,
            &csv_content,
            &target_folder,
            now_unix(),
        );
        csv_content.zeroize();

        let summary = res.map_err(PassError::InvalidInput)?;
        if summary.imported_entries > 0 {
            if let Err(err) = self.write_state_locked(st) {
                st.payload.entries = prev_entries;
                st.payload.folders = prev_folders;
                st.payload.folder_records = prev_folder_records;
                return Err(err);
            }
        }
        Ok(summary)
    }

    pub fn import_cxf_json(
        &self,
        mut json_content: String,
        target_folder: String,
    ) -> Result<ImportSummary, PassError> {
        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let prev_entries = st.payload.entries.clone();
        let prev_passkeys = st.payload.passkeys.clone();
        let prev_folders = st.payload.folders.clone();
        let prev_folder_records = st.payload.folder_records.clone();
        let res = import_csv::import_cxf_json_into_payload(
            &mut st.payload,
            &json_content,
            &target_folder,
            now_unix(),
        );
        json_content.zeroize();

        let summary = res.map_err(PassError::InvalidInput)?;
        if summary.imported_entries > 0 || summary.imported_passkeys > 0 {
            if let Err(err) = self.write_state_locked(st) {
                st.payload.entries = prev_entries;
                st.payload.passkeys = prev_passkeys;
                st.payload.folders = prev_folders;
                st.payload.folder_records = prev_folder_records;
                return Err(err);
            }
        }
        Ok(summary)
    }

    pub fn merge_encrypted_vault(&self, remote_bytes: Vec<u8>) -> Result<u32, PassError> {
        Ok(self.merge_remote(remote_bytes)?.pulled)
    }

    /// Merges a remote encrypted vault blob from the sync server and reports:
    /// - `pulled`: how many remote changes were applied locally (0 if none)
    /// - `local_ahead`: whether the local vault has changes missing from or newer than `remote_bytes`
    ///
    /// Clients should only `PUT` back to the server when `local_ahead` is true so idle syncs
    /// never create redundant server versions due to random encryption nonces.
    pub fn merge_remote(&self, remote_bytes: Vec<u8>) -> Result<MergeRemoteResult, PassError> {
        if remote_bytes.len() as u64 > storage::MAX_VAULT_BYTES {
            return Err(PassError::InvalidInput(
                "Remote vault exceeds maximum allowed size".into(),
            ));
        }
        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let plaintext = crypto::decrypt_vault(&remote_bytes, &st.key)
            .map_err(|_| PassError::InvalidPassword)?;
        let remote_payload = Self::decode_vault_payload(&plaintext)?;

        let prev_payload = st.payload.clone();
        let mut merged = st.payload.clone();
        let raw_pulled = merged
            .merge(&remote_payload)
            .map_err(|_| PassError::VaultMismatch)?;

        let mut remote_check = remote_payload.clone();
        let pushed = remote_check
            .merge(&merged)
            .map_err(|_| PassError::VaultMismatch)?;
        let local_ahead = pushed > 0 || merged.key_epoch > remote_payload.key_epoch;

        let mut pulled = raw_pulled as u32;
        if raw_pulled > 0 {
            let cutoff = now_unix().saturating_sub(TOMBSTONE_TTL_SECS);
            let mut pruned = merged.clone();
            pruned.prune_tombstones(cutoff);
            if pruned == prev_payload {
                // Only expired tombstones that were already pruned locally arrived.
                pulled = 0;
            } else {
                st.payload = merged;
                if let Err(err) = self.write_state_locked(st) {
                    st.payload = prev_payload;
                    return Err(err);
                }
            }
        }

        Ok(MergeRemoteResult {
            pulled,
            local_ahead,
        })
    }

    /// Adopts a rotated master password from a newer remote vault (`remote.key_epoch > local.key_epoch`),
    /// merging all local offline changes into the rotated vault and re-encrypting disk storage with
    /// the remote's KDF parameters and derived key.
    pub fn merge_remote_with_new_password(
        &self,
        remote_bytes: Vec<u8>,
        new_password: String,
    ) -> Result<MergeRemoteResult, PassError> {
        let new_password = Zeroizing::new(new_password);
        if new_password.len() > MAX_MASTER_PASSWORD_BYTES {
            return Err(PassError::InvalidPassword);
        }
        if remote_bytes.len() as u64 > storage::MAX_VAULT_BYTES {
            return Err(PassError::InvalidInput(
                "Remote vault exceeds maximum allowed size".into(),
            ));
        }

        let (new_kdf, _) = crypto::parse_header(&remote_bytes)
            .map_err(|_| PassError::Serialization("Invalid remote vault format".into()))?;
        let new_key = crypto::derive_key(&new_password, &new_kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
        let plaintext = crypto::decrypt_vault(&remote_bytes, &new_key)
            .map_err(|_| PassError::InvalidPassword)?;
        let remote_payload = Self::decode_vault_payload(&plaintext)?;

        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        if !st.payload.vault_id.is_empty()
            && !remote_payload.vault_id.is_empty()
            && st.payload.vault_id != remote_payload.vault_id
        {
            return Err(PassError::VaultMismatch);
        }
        if remote_payload.key_epoch <= st.payload.key_epoch {
            return Err(PassError::KeyEpochMismatch);
        }

        let prev_payload = st.payload.clone();
        let prev_key = st.key.clone();
        let prev_kdf = st.kdf;

        let mut merged = st.payload.clone();
        let raw_pulled = merged
            .merge(&remote_payload)
            .map_err(|_| PassError::VaultMismatch)?;
        merged.key_epoch = remote_payload.key_epoch;

        let mut remote_check = remote_payload.clone();
        let pushed = remote_check
            .merge(&merged)
            .map_err(|_| PassError::VaultMismatch)?;
        let local_ahead = pushed > 0;

        st.payload = merged;
        st.key = new_key;
        st.kdf = new_kdf;

        if let Err(err) = self.write_state_locked(st) {
            st.payload = prev_payload;
            st.key = prev_key;
            st.kdf = prev_kdf;
            return Err(err);
        }

        match storage::bump_lock_epoch_locked(&self.path) {
            Ok(new_epoch) => {
                st.opened_lock_epoch = new_epoch;
                Ok(MergeRemoteResult {
                    pulled: raw_pulled as u32,
                    local_ahead,
                })
            }
            Err(e) => {
                *guard = None;
                Err(PassError::Storage(e.to_string()))
            }
        }
    }

    /// Merges an encrypted `.passvault` backup decrypted with its own `backup_password`
    /// (needed when the backup was created before a master-password or salt rotation).
    pub fn merge_encrypted_vault_with_password(
        &self,
        remote_bytes: Vec<u8>,
        backup_password: String,
    ) -> Result<u32, PassError> {
        let backup_password = Zeroizing::new(backup_password);
        if backup_password.len() > MAX_MASTER_PASSWORD_BYTES {
            return Err(PassError::InvalidPassword);
        }
        if remote_bytes.len() as u64 > storage::MAX_VAULT_BYTES {
            return Err(PassError::InvalidInput(
                "Remote vault exceeds maximum allowed size".into(),
            ));
        }
        let (kdf, _) = crypto::parse_header(&remote_bytes)
            .map_err(|_| PassError::Serialization("Invalid backup vault format".into()))?;
        let backup_key = crypto::derive_key(&backup_password, &kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
        let plaintext = crypto::decrypt_vault(&remote_bytes, &backup_key)
            .map_err(|_| PassError::InvalidPassword)?;
        let remote_payload = Self::decode_vault_payload(&plaintext)?;

        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;
        let prev_payload = st.payload.clone();
        let changed = st
            .payload
            .merge(&remote_payload)
            .map_err(|_| PassError::VaultMismatch)?;
        if changed > 0 {
            if let Err(err) = self.write_state_locked(st) {
                st.payload = prev_payload;
                return Err(err);
            }
        }
        Ok(changed as u32)
    }

    pub fn list_passkeys(&self) -> Result<Vec<PasskeySummary>, PassError> {
        let mut guard = self.lock_state()?;
        let st = self.sync_shared_or_lock(&mut guard)?;
        let mut list = st.payload.active_passkeys();
        list.sort_by(|a, b| {
            a.rp_id
                .cmp(&b.rp_id)
                .then_with(|| a.user_name.cmp(&b.user_name))
        });
        Ok(list)
    }

    pub fn find_passkeys_for_rp(
        &self,
        rp_id: String,
        allow_credential_ids: Vec<String>,
    ) -> Result<Vec<PasskeySummary>, PassError> {
        let rp = rp_id.trim().to_lowercase();
        if !passkey::is_valid_rp_id(&rp) {
            return Ok(Vec::new());
        }
        let list = self.list_passkeys()?;
        Ok(list
            .into_iter()
            .filter(|p| {
                p.rp_id == rp
                    && (allow_credential_ids.is_empty()
                        || allow_credential_ids.contains(&p.credential_id))
            })
            .collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_passkey(
        &self,
        rp_id: String,
        rp_name: String,
        user_id_b64url: String,
        user_name: String,
        user_display_name: String,
        exclude_credential_ids: Vec<String>,
        user_verified: bool,
    ) -> Result<PasskeyCreation, PassError> {
        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let normalized_rp = rp_id.trim().to_lowercase();
        if !exclude_credential_ids.is_empty()
            && st.payload.passkeys.iter().any(|p| {
                p.deleted_at.is_none()
                    && p.rp_id == normalized_rp
                    && exclude_credential_ids.contains(&p.credential_id)
            })
        {
            return Err(PassError::AlreadyExists);
        }

        let now = now_unix();
        let (record, creation) = passkey::create_passkey(
            &normalized_rp,
            &rp_name,
            &user_id_b64url,
            &user_name,
            &user_display_name,
            user_verified,
            now,
        )
        .map_err(PassError::Passkey)?;

        st.payload.passkeys.push(record);
        if let Err(err) = self.write_state_locked(st) {
            st.payload.passkeys.pop();
            return Err(err);
        }
        Ok(creation)
    }

    pub fn sign_passkey(
        &self,
        credential_id: String,
        rp_id: String,
        client_data_json_b64url: String,
        user_verified: bool,
    ) -> Result<PasskeyAssertion, PassError> {
        self.sign_passkey_inner(
            &rp_id.trim().to_lowercase(),
            &credential_id,
            &client_data_json_b64url,
            user_verified,
            None,
        )
    }

    /// Kotlin must derive expected_origin from the caller's signing certificate
    /// after verifying its Digital Asset Links association with rp_id.
    pub fn sign_android_passkey(
        &self,
        rp_id: String,
        credential_id: String,
        client_data_json_b64url: String,
        expected_origin: String,
        user_verified: bool,
    ) -> Result<PasskeyAssertion, PassError> {
        self.sign_passkey_inner(
            &rp_id,
            &credential_id,
            &client_data_json_b64url,
            user_verified,
            Some(&expected_origin),
        )
    }

    /// Signs a passkey assertion using a pre-computed SHA-256 clientDataHash
    /// supplied by a verified privileged browser through Android Credential Manager.
    pub fn sign_passkey_with_hash(
        &self,
        rp_id: String,
        credential_id: String,
        client_data_hash: Vec<u8>,
        user_verified: bool,
    ) -> Result<PasskeyAssertion, PassError> {
        self.sign_passkey_commit(
            &rp_id.trim().to_lowercase(),
            &credential_id,
            |rec, next_count| {
                passkey::sign_assertion_with_hash(rec, next_count, &client_data_hash, user_verified)
            },
        )
    }

    pub fn delete_passkey(&self, id: String) -> Result<(), PassError> {
        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let idx = st
            .payload
            .passkeys
            .iter()
            .position(|p| p.id == id && p.deleted_at.is_none())
            .ok_or(PassError::EntryNotFound)?;

        let backup = st.payload.passkeys[idx].clone();
        {
            let record = &mut st.payload.passkeys[idx];
            let now = now_unix().max(record.updated_at);
            record.private_key_bytes.zeroize();
            record.private_key_bytes.clear();
            record.user_name.clear();
            record.user_display_name.clear();
            record.deleted_at = Some(now);
            record.updated_at = now;
            record.revision = record.revision.saturating_add(1);
        }

        if let Err(err) = self.write_state_locked(st) {
            st.payload.passkeys[idx] = backup;
            return Err(err);
        }
        Ok(())
    }

    pub fn seed_sample_entries(&self) -> Result<(), PassError> {
        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        if !st.payload.entries.is_empty() {
            return Ok(());
        }

        let now = now_unix();
        let samples = vec![
            (
                "GitHub",
                "personal-account",
                "DEVELOPER TOOL",
                "Personal",
                "mxwq",
                "Gh#92kL!mP4xQ7vR2wZ",
                "github.com",
                "JBSWY3DPEHPK3PXP",
                now - 5 * 86400,
            ),
            (
                "Dropbox",
                "work-sync",
                "CLOUD STORAGE",
                "Work",
                "work@mxwq.dev",
                "Db$48nT@cV9jK3mB6pQ",
                "dropbox.com",
                "",
                now - 12 * 86400,
            ),
            (
                "Framer",
                "design-team",
                "DEVELOPER TOOL",
                "Work",
                "framer_user",
                "Fr!84wX#pL2qM9vN5kT",
                "framer.com",
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                now - 2 * 86400,
            ),
            (
                "Stripe",
                "admin",
                "FINANCE",
                "Finance",
                "billing@company.io",
                "St@61zR$kH8bW3nC7yF",
                "dashboard.stripe.com",
                "",
                now - 9 * 86400,
            ),
            (
                "Amazon",
                "prime-personal",
                "SHOPPING",
                "Personal",
                "max.personal@icloud.com",
                "Am#73vD!tJ4mQ8xP2rL",
                "amazon.com",
                "",
                now - 21 * 86400,
            ),
        ];

        for (title, subtitle, category, folder, username, password, website, totp_secret, ts) in
            samples
        {
            st.payload.entries.push(VaultEntry {
                id: uuid::Uuid::new_v4().to_string(),
                title: title.to_string(),
                subtitle: subtitle.to_string(),
                category: category.to_string(),
                folder: folder.to_string(),
                username: username.to_string(),
                password: password.to_string(),
                website: website.to_string(),
                extra_websites: Vec::new(),
                totp_secret: totp_secret.to_string(),
                notes: String::new(),
                created_at: ts,
                updated_at: ts,
                deleted_at: None,
                revision: 1,
            });
        }
        self.write_state_locked(st)
    }
}

impl VaultHandle {
    fn sign_passkey_inner(
        &self,
        rp: &str,
        credential_id: &str,
        client_data_json_b64url: &str,
        user_verified: bool,
        android_origin: Option<&str>,
    ) -> Result<PasskeyAssertion, PassError> {
        self.sign_passkey_commit(rp, credential_id, |rec, next_count| {
            passkey::sign_assertion_with_origin(
                rec,
                next_count,
                client_data_json_b64url,
                user_verified,
                android_origin,
            )
        })
    }

    fn sign_passkey_commit<F>(
        &self,
        rp: &str,
        credential_id: &str,
        sign_fn: F,
    ) -> Result<PasskeyAssertion, PassError>
    where
        F: FnOnce(&models::PasskeyRecord, u32) -> Result<PasskeyAssertion, String>,
    {
        let mut guard = self.lock_state()?;
        let (st, _flock) = self.prepare_write_locked(&mut guard)?;

        let idx = st
            .payload
            .passkeys
            .iter()
            .position(|p| {
                p.deleted_at.is_none() && p.credential_id == credential_id && p.rp_id == rp
            })
            .ok_or(PassError::EntryNotFound)?;

        let old_count = st.payload.passkeys[idx].sign_count;
        let next_count = old_count.saturating_add(1);
        let assertion =
            sign_fn(&st.payload.passkeys[idx], next_count).map_err(PassError::Passkey)?;

        let old_updated = st.payload.passkeys[idx].updated_at;
        let old_rev = st.payload.passkeys[idx].revision;
        st.payload.passkeys[idx].sign_count = next_count;
        st.payload.passkeys[idx].updated_at = now_unix().max(old_updated);
        st.payload.passkeys[idx].revision = old_rev.saturating_add(1);

        if let Err(err) = self.write_state_locked(st) {
            st.payload.passkeys[idx].sign_count = old_count;
            st.payload.passkeys[idx].updated_at = old_updated;
            st.payload.passkeys[idx].revision = old_rev;
            return Err(err);
        }
        Ok(assertion)
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, Option<UnlockedState>>, PassError> {
        self.state.lock().map_err(|_| PassError::Locked)
    }

    fn require_unlocked_checked<'a>(
        path: &std::path::Path,
        guard: &'a mut Option<UnlockedState>,
    ) -> Result<&'a mut UnlockedState, PassError> {
        let should_lock = match guard.as_ref() {
            Some(st) => match storage::read_lock_epoch_strict(path) {
                Ok(current) => current != st.opened_lock_epoch,
                Err(_) => true, // Fail closed if .epoch is deleted, symlinked, or corrupted.
            },
            None => return Err(PassError::Locked),
        };
        if should_lock {
            *guard = None;
            return Err(PassError::Locked);
        }
        guard.as_mut().ok_or(PassError::Locked)
    }

    fn read_vault_and_epoch(
        path_buf: &std::path::Path,
    ) -> Result<(Vec<u8>, FileStamp, LockEpoch), PassError> {
        {
            let _flock = storage::acquire_lock(path_buf, false)
                .map_err(|e| PassError::Storage(e.to_string()))?;
            let (raw, stamp) = Self::read_vault_file(path_buf)?;
            if let Ok(epoch) = storage::read_lock_epoch_strict(path_buf) {
                return Ok((raw, stamp, epoch));
            }
        }
        // Epoch missing or legacy integer format — upgrade atomically under LOCK_EX.
        let _flock =
            storage::acquire_lock(path_buf, true).map_err(|e| PassError::Storage(e.to_string()))?;
        let (raw, stamp) = Self::read_vault_file(path_buf)?;
        let epoch = storage::ensure_lock_epoch_initialized_locked(path_buf)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        Ok((raw, stamp, epoch))
    }

    fn read_vault_file(path: &std::path::Path) -> Result<(Vec<u8>, FileStamp), PassError> {
        storage::read_file_with_stamp(path).map_err(|e| match e {
            storage::StorageError::Io(ref io_err)
                if io_err.kind() == std::io::ErrorKind::NotFound =>
            {
                PassError::NotFound
            }
            other => PassError::Storage(other.to_string()),
        })
    }

    fn decode_vault_payload(plaintext: &[u8]) -> Result<VaultPayload, PassError> {
        let payload: VaultPayload = serde_json::from_slice(plaintext)
            .map_err(|e| PassError::Serialization(e.to_string()))?;
        if payload.schema_version == 0 || payload.schema_version > models::CURRENT_SCHEMA_VERSION {
            return Err(PassError::Serialization(format!(
                "Unsupported vault schema version {}",
                payload.schema_version
            )));
        }
        Ok(payload)
    }

    fn decrypt_and_build(
        path: PathBuf,
        raw: &[u8],
        key: Zeroizing<[u8; KEY_LEN]>,
        kdf: KdfParams,
        disk_stamp: Option<FileStamp>,
        opened_lock_epoch: LockEpoch,
    ) -> Result<Self, PassError> {
        let plaintext = crypto::decrypt_vault(raw, &key).map_err(|_| PassError::InvalidPassword)?;
        let payload = Self::decode_vault_payload(&plaintext)?;
        Ok(Self {
            path,
            state: Mutex::new(Some(UnlockedState {
                key,
                kdf,
                payload,
                disk_stamp,
                opened_lock_epoch,
            })),
        })
    }

    /// Fail-closed disk sync for read operations: if lock epoch changed/missing, vault file
    /// disappeared, permissions became unsafe, or ciphertext/key changed externally, locks
    /// and zeroizes in-memory secrets immediately.
    fn sync_shared_or_lock<'a>(
        &self,
        guard: &'a mut Option<UnlockedState>,
    ) -> Result<&'a mut UnlockedState, PassError> {
        Self::require_unlocked_checked(&self.path, guard)?;
        let _flock = match storage::acquire_lock(&self.path, false) {
            Ok(f) => f,
            Err(_) => {
                *guard = None;
                return Err(PassError::Locked);
            }
        };
        let sync_res = {
            let st = guard.as_mut().ok_or(PassError::Locked)?;
            self.merge_disk_if_changed_locked(st)
        };
        if sync_res.is_err() {
            *guard = None;
            return Err(PassError::Locked);
        }
        guard.as_mut().ok_or(PassError::Locked)
    }

    /// Fail-closed exclusive lock + disk sync for write operations.
    fn prepare_write_locked<'a>(
        &self,
        guard: &'a mut Option<UnlockedState>,
    ) -> Result<(&'a mut UnlockedState, storage::VaultFileLock), PassError> {
        Self::require_unlocked_checked(&self.path, guard)?;
        let flock = match storage::acquire_lock(&self.path, true) {
            Ok(f) => f,
            Err(e) => {
                *guard = None;
                return Err(PassError::Storage(e.to_string()));
            }
        };
        let sync_res = {
            let st = guard.as_mut().ok_or(PassError::Locked)?;
            self.merge_disk_if_changed_locked(st)
        };
        if sync_res.is_err() {
            *guard = None;
            return Err(PassError::Locked);
        }
        let st = guard.as_mut().ok_or(PassError::Locked)?;
        Ok((st, flock))
    }

    fn merge_disk_if_changed_locked(&self, st: &mut UnlockedState) -> Result<bool, PassError> {
        let current_stamp = storage::file_stamp(&self.path).ok_or(PassError::NotFound)?;
        if Some(current_stamp) == st.disk_stamp {
            return Ok(false);
        }
        let (raw, stamp) = Self::read_vault_file(&self.path)?;
        let plaintext =
            crypto::decrypt_vault(&raw, &st.key).map_err(|_| PassError::InvalidPassword)?;
        let disk_payload = Self::decode_vault_payload(&plaintext)?;
        let mut merged = st.payload.clone();
        let changed = merged
            .merge(&disk_payload)
            .map_err(|_| PassError::VaultMismatch)?;
        st.payload = merged;
        st.disk_stamp = Some(stamp);
        Ok(changed > 0)
    }

    fn encrypt_state_bytes(st: &UnlockedState) -> Result<Vec<u8>, PassError> {
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&st.payload).map_err(|e| PassError::Serialization(e.to_string()))?,
        );
        let encrypted = crypto::encrypt_vault(&plaintext, &st.key, &st.kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
        if encrypted.len() as u64 > storage::MAX_VAULT_BYTES {
            return Err(PassError::Storage(
                "Encrypted vault exceeds maximum size".into(),
            ));
        }
        Ok(encrypted)
    }

    fn write_state_locked(&self, st: &mut UnlockedState) -> Result<(), PassError> {
        let cutoff = now_unix().saturating_sub(TOMBSTONE_TTL_SECS);
        st.payload.prune_tombstones(cutoff);
        let encrypted = Self::encrypt_state_bytes(st)?;
        let stamp = storage::write_atomic_with_stamp(&self.path, &encrypted)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        st.disk_stamp = Some(stamp);
        Ok(())
    }
}

#[uniffi::export]
pub fn evaluate_password_strength(password: String) -> PasswordStrength {
    strength::evaluate_password(&password)
}

#[uniffi::export]
pub fn validate_master_password_strength(password: String) -> Result<(), PassError> {
    strength::validate_master_password(&password).map_err(PassError::WeakPassword)
}

#[uniffi::export]
pub fn validate_passkey_rp_id(rp_id: String, host: String) -> bool {
    passkey::is_valid_rp_for_host(&rp_id, &host)
}

#[uniffi::export]
pub fn generate_secure_password(options: PasswordOptions) -> String {
    generator::generate_password(&options)
}

#[uniffi::export]
pub fn vault_exists(path: String) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

#[uniffi::export]
pub fn generate_totp(secret_or_uri: String) -> Result<TotpCode, PassError> {
    totp::generate_totp_now(&secret_or_uri).map_err(PassError::InvalidTotp)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn contains_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle_lower.as_bytes();
        if n.is_empty() {
            return true;
        }
        if n.len() > h.len() {
            return false;
        }
        return h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n));
    }
    haystack.to_lowercase().contains(needle_lower)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const STRONG_PW: &str = "correct-horse-battery-99!";
    const STRONG_PW_2: &str = "galaxy-timber-anchor-77#";

    fn private_tempdir() -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    #[test]
    fn roundtrip_create_change_password_backup_and_lock_epoch() {
        let dir = private_tempdir();
        let vault_path = dir.path().join("test.passvault");
        let backup_path = dir.path().join("backup.passvault");
        let path_str = vault_path.to_string_lossy().to_string();

        // Weak/short master passwords rejected
        assert!(matches!(
            VaultHandle::create(path_str.clone(), "123456".into()),
            Err(PassError::WeakPassword(_))
        ));
        assert!(matches!(
            VaultHandle::create(path_str.clone(), "Summer2024!!".into()),
            Err(PassError::WeakPassword(_))
        ));

        let handle = VaultHandle::create(path_str.clone(), STRONG_PW.into()).unwrap();
        let created = handle
            .add_entry(EntryDraft {
                title: "Framer".into(),
                subtitle: "design-team".into(),
                category: "DEVELOPER TOOL".into(),
                folder: "Work".into(),
                username: "framer_user".into(),
                password: "Tr0ub4dor&3!ExtraStrong".into(),
                website: "framer.com".into(),
                extra_websites: vec![],
                totp_secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
                notes: "".into(),
            })
            .unwrap();

        // Companion session (simulating pass-nmh) locks when Pass.app calls lock_all_sessions
        let companion =
            VaultHandle::open_with_password(path_str.clone(), STRONG_PW.into()).unwrap();
        assert!(companion.is_unlocked());
        handle.lock_all_sessions().unwrap();
        assert!(!companion.is_unlocked());
        assert!(matches!(
            companion.list_entry_summaries(String::new()),
            Err(PassError::Locked)
        ));

        // Reopen, export backup, change master password
        let reopened = VaultHandle::open_with_password(path_str.clone(), STRONG_PW.into()).unwrap();
        reopened
            .export_encrypted_backup(backup_path.to_string_lossy().to_string())
            .unwrap();
        assert!(backup_path.exists());

        assert!(matches!(
            reopened.change_master_password("wrong-current-pass".into(), STRONG_PW_2.into()),
            Err(PassError::InvalidPassword)
        ));
        reopened
            .change_master_password(STRONG_PW.into(), STRONG_PW_2.into())
            .unwrap();
        reopened.lock();

        // Old password no longer works; new password opens the vault with entry intact
        assert!(VaultHandle::open_with_password(path_str.clone(), STRONG_PW.into()).is_err());
        let with_new =
            VaultHandle::open_with_password(path_str.clone(), STRONG_PW_2.into()).unwrap();
        assert_eq!(
            with_new.get_entry(created.id.clone()).unwrap().title,
            "Framer"
        );

        // Automatic rolling .bak must NOT be created (old keys/passwords must not linger on disk).
        assert!(!dir.path().join("test.passvault.bak").exists());

        with_new.delete_entry(created.id).unwrap();
        assert!(with_new
            .list_entry_summaries(String::new())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn tampered_ciphertext_and_kdf_bounds_are_rejected() {
        let dir = private_tempdir();
        let vault_path = dir.path().join("tamper.passvault");
        let path_str = vault_path.to_string_lossy().to_string();

        let _ = VaultHandle::create(path_str.clone(), STRONG_PW.into()).unwrap();
        let mut bytes = std::fs::read(&vault_path).unwrap();

        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(&vault_path, &bytes).unwrap();
        assert!(VaultHandle::open_with_password(path_str.clone(), STRONG_PW.into()).is_err());

        bytes[5..9].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(crypto::parse_header(&bytes).is_err());
        bytes[5..9].copy_from_slice(&1024u32.to_le_bytes());
        assert!(crypto::parse_header(&bytes).is_err());

        bytes[5..9].copy_from_slice(&(256 * 1024u32).to_le_bytes());
        bytes[9..13].copy_from_slice(&16u32.to_le_bytes());
        assert!(crypto::parse_header(&bytes).is_err());
    }

    #[test]
    fn concurrent_handles_auto_merge_from_disk() {
        let dir = private_tempdir();
        let path = dir
            .path()
            .join("shared.passvault")
            .to_string_lossy()
            .to_string();

        let app = VaultHandle::create(path.clone(), STRONG_PW.into()).unwrap();
        let key = app.export_key_for_keychain(STRONG_PW.into()).unwrap();
        let nmh = VaultHandle::open_with_key(path.clone(), key).unwrap();

        let created = nmh
            .create_passkey(
                "github.com".into(),
                "GitHub".into(),
                "dXNlcg".into(),
                "mxwq".into(),
                "Max".into(),
                vec![],
                false,
            )
            .unwrap();

        assert!(matches!(
            nmh.create_passkey(
                "github.com".into(),
                "GitHub".into(),
                "dXNlcg".into(),
                "mxwq".into(),
                "Max".into(),
                vec![created.credential_id.clone()],
                false,
            ),
            Err(PassError::AlreadyExists)
        ));

        let _ = app
            .add_entry(EntryDraft {
                title: "GitHub".into(),
                subtitle: "personal".into(),
                category: "DEV".into(),
                folder: "Personal".into(),
                username: "mxwq".into(),
                password: "StrongPassword!99".into(),
                website: "github.com".into(),
                extra_websites: vec![],
                totp_secret: "".into(),
                notes: "".into(),
            })
            .unwrap();

        assert_eq!(app.list_passkeys().unwrap().len(), 1);
        assert_eq!(nmh.list_entry_summaries(String::new()).unwrap().len(), 1);
    }

    #[test]
    fn lww_merge_checks_vault_id_and_merges_same_vault() {
        let dir = private_tempdir();
        let path_a = dir.path().join("a.passvault").to_string_lossy().to_string();
        let path_b = dir.path().join("b.passvault").to_string_lossy().to_string();
        let path_c = dir.path().join("c.passvault").to_string_lossy().to_string();

        let a = VaultHandle::create(path_a.clone(), STRONG_PW.into()).unwrap();
        let key = a.export_key_for_keychain(STRONG_PW.into()).unwrap();
        let _ = a
            .add_entry(EntryDraft {
                title: "GitHub".into(),
                subtitle: "personal".into(),
                category: "DEV".into(),
                folder: "Personal".into(),
                username: "mxwq".into(),
                password: "StrongPassword!99".into(),
                website: "github.com".into(),
                extra_websites: vec![],
                totp_secret: "".into(),
                notes: "".into(),
            })
            .unwrap();

        // Same vault copy merges cleanly
        std::fs::copy(&path_a, &path_b).unwrap();
        let b = VaultHandle::open_with_key(path_b.clone(), key.clone()).unwrap();
        let _ = b
            .add_entry(EntryDraft {
                title: "Stripe".into(),
                subtitle: "admin".into(),
                category: "FINANCE".into(),
                folder: "Finance".into(),
                username: "admin".into(),
                password: "AnotherStrong#88".into(),
                website: "stripe.com".into(),
                extra_websites: vec![],
                totp_secret: "".into(),
                notes: "".into(),
            })
            .unwrap();

        let b_bytes = std::fs::read(&path_b).unwrap();
        // 1 new entry ("Stripe") + 1 new folder record ("Finance")
        assert_eq!(a.merge_encrypted_vault(b_bytes.clone()).unwrap(), 2);
        assert_eq!(a.merge_encrypted_vault(b_bytes).unwrap(), 0);
        assert_eq!(a.list_entry_summaries(String::new()).unwrap().len(), 2);

        // Distinct vault_id must be rejected even if encrypted with same key
        let _c = VaultHandle::create(path_c.clone(), STRONG_PW.into()).unwrap();
        let c_bytes = std::fs::read(&path_c).unwrap();
        assert!(a.merge_encrypted_vault(c_bytes).is_err());
    }

    #[test]
    fn folders_create_rename_delete_persist() {
        let dir = private_tempdir();
        let path = dir
            .path()
            .join("folders.passvault")
            .to_string_lossy()
            .to_string();

        let h = VaultHandle::create(path.clone(), STRONG_PW.into()).unwrap();
        assert!(h.list_folders().unwrap().is_empty());

        let created = h.create_folder("  Banking  ".into()).unwrap();
        assert_eq!(created, "Banking");
        assert_eq!(h.list_folders().unwrap(), vec!["Banking".to_string()]);

        // Persists across lock/reopen even when empty
        h.lock();
        let reopened = VaultHandle::open_with_password(path.clone(), STRONG_PW.into()).unwrap();
        assert_eq!(
            reopened.list_folders().unwrap(),
            vec!["Banking".to_string()]
        );

        let entry = reopened
            .add_entry(EntryDraft {
                title: "Bank".into(),
                subtitle: "main".into(),
                category: "FINANCE".into(),
                folder: "Banking".into(),
                username: "user".into(),
                password: "StrongPassword!99".into(),
                website: "bank.example".into(),
                extra_websites: vec![],
                totp_secret: "".into(),
                notes: "".into(),
            })
            .unwrap();
        assert_eq!(entry.folder, "Banking");

        let renamed = reopened
            .rename_folder("Banking".into(), "Finance".into())
            .unwrap();
        assert_eq!(renamed, "Finance");
        assert_eq!(
            reopened.list_folders().unwrap(),
            vec!["Finance".to_string()]
        );
        assert_eq!(
            reopened.list_entry_summaries(String::new()).unwrap()[0].folder,
            "Finance"
        );

        reopened.delete_folder("Finance".into()).unwrap();
        assert!(reopened.list_folders().unwrap().is_empty());
        let remaining = reopened.list_entry_summaries(String::new()).unwrap();
        assert_eq!(remaining.len(), 1);
        assert!(remaining[0].folder.is_empty());

        // Nested folders + move_folder + cycle rejection
        reopened.create_folder("Work/Cloud".into()).unwrap();
        reopened.create_folder("Personal".into()).unwrap();
        let moved = reopened
            .move_folder("Work/Cloud".into(), "Personal".into())
            .unwrap();
        assert_eq!(moved, "Personal/Cloud");
        assert!(reopened
            .move_folder("Personal".into(), "Personal/Cloud".into())
            .is_err());
        let to_root = reopened
            .move_folder("Personal/Cloud".into(), "".into())
            .unwrap();
        assert_eq!(to_root, "Cloud");

        // Extra websites deduplication and append
        let updated = reopened
            .add_websites_to_entry(
                entry.id.clone(),
                vec![
                    "bank.example".into(),
                    "app.bank.example".into(),
                    "  pay.bank.example ".into(),
                ],
            )
            .unwrap();
        assert_eq!(updated.website, "bank.example");
        assert_eq!(
            updated.extra_websites,
            vec![
                "app.bank.example".to_string(),
                "pay.bank.example".to_string()
            ]
        );
    }

    #[test]
    fn adversarial_fail_closed_on_tamper_deletion_epoch_and_permissions() {
        let dir = private_tempdir();
        let vault_path = dir.path().join("adv.passvault");
        let path_str = vault_path.to_string_lossy().to_string();

        // 1. Deleting .epoch file locks open session immediately (C2)
        let h = VaultHandle::create(path_str.clone(), STRONG_PW.into()).unwrap();
        let epoch_path = dir.path().join(".adv.passvault.epoch");
        assert!(epoch_path.exists());
        std::fs::remove_file(&epoch_path).unwrap();
        assert!(!h.is_unlocked());
        assert!(matches!(
            h.list_entry_summaries(String::new()),
            Err(PassError::Locked)
        ));

        // Recreating .epoch with a guessed token must still not unlock old handle
        let h2 = VaultHandle::open_with_password(path_str.clone(), STRONG_PW.into()).unwrap();
        assert!(h2.is_unlocked());
        std::fs::write(&epoch_path, "1:0000000000000001").unwrap();
        assert!(!h2.is_unlocked());

        // 2. Replacing vault with tampered ciphertext fails closed on read & write (C1)
        let h3 = VaultHandle::open_with_password(path_str.clone(), STRONG_PW.into()).unwrap();
        let mut tampered = std::fs::read(&vault_path).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        let tmp_bad = dir.path().join("bad.tmp");
        std::fs::write(&tmp_bad, &tampered).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_bad, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::rename(&tmp_bad, &vault_path).unwrap();
        assert!(matches!(
            h3.list_entry_summaries(String::new()),
            Err(PassError::Locked)
        ));
        assert!(!h3.is_unlocked());

        // 3. Deleting vault file while open fails closed (C1)
        let dir2 = private_tempdir();
        let vp2 = dir2.path().join("del.passvault");
        let h_del =
            VaultHandle::create(vp2.to_string_lossy().to_string(), STRONG_PW.into()).unwrap();
        std::fs::remove_file(&vp2).unwrap();
        assert!(matches!(
            h_del.list_entry_summaries(String::new()),
            Err(PassError::Locked)
        ));
        assert!(!h_del.is_unlocked());

        // 4. Symlink vault & overly permissive directory/file rejected (S4, S5)
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let perm_dir = tempdir().unwrap();
            std::fs::set_permissions(perm_dir.path(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let bad_dir_vault = perm_dir.path().join("v.passvault");
            assert!(VaultHandle::create(
                bad_dir_vault.to_string_lossy().to_string(),
                STRONG_PW.into()
            )
            .is_err());

            let sym_dir = private_tempdir();
            let real_v = sym_dir.path().join("real.passvault");
            let sym_v = sym_dir.path().join("sym.passvault");
            let _ = VaultHandle::create(real_v.to_string_lossy().to_string(), STRONG_PW.into())
                .unwrap();
            symlink(&real_v, &sym_v).unwrap();
            assert!(VaultHandle::open_with_password(
                sym_v.to_string_lossy().to_string(),
                STRONG_PW.into()
            )
            .is_err());

            std::fs::set_permissions(&real_v, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(VaultHandle::open_with_password(
                real_v.to_string_lossy().to_string(),
                STRONG_PW.into()
            )
            .is_err());
        }
    }

    #[test]
    fn android_passkey_requires_exact_rp_verified_user_and_certificate_origin() {
        let dir = private_tempdir();
        let path = dir.path().join("android.passvault");
        let h = VaultHandle::create(path.to_string_lossy().into_owned(), STRONG_PW.into()).unwrap();
        let rp = "example.com";
        let id = h
            .create_passkey(
                rp.into(),
                "Example".into(),
                "dXNlcg".into(),
                "user".into(),
                "User".into(),
                vec![],
                true,
            )
            .unwrap()
            .credential_id;
        let origin = format!("android:apk-key-hash:{}", "A".repeat(43));
        let data = |o: &str| {
            format!(
                r#"{{"type":"webauthn.get","challenge":"YWJj","origin":"{o}","crossOrigin":false}}"#
            )
        };
        let sign = |rp: &str, json: &str, expected: &str, uv| {
            h.sign_android_passkey(
                rp.into(),
                id.clone(),
                passkey::b64url_encode(json.as_bytes()),
                expected.into(),
                uv,
            )
        };
        let valid = data(&origin);
        for other in [
            "other.com",
            "sub.example.com",
            "Example.com",
            "example.com ",
        ] {
            assert!(matches!(
                sign(other, &valid, &origin, true),
                Err(PassError::EntryNotFound)
            ));
        }
        assert!(sign(rp, &valid, &origin, false).is_err());
        assert!(sign(rp, &valid, &origin.replace('A', "Q"), true).is_err());
        assert!(h
            .sign_passkey(
                id.clone(),
                rp.into(),
                passkey::b64url_encode(valid.as_bytes()),
                true
            )
            .is_err());
        for bad in [
            "https://example.com".into(),
            format!("{origin}="),
            format!("{}B", &origin[..origin.len() - 1]),
            origin[..origin.len() - 1].into(),
            origin.replacen('A', "+", 1),
            origin.replace("android:", "Android:"),
        ] {
            assert!(sign(rp, &data(&bad), &bad, true).is_err(), "{bad}");
        }
        for bad in [
            valid.replace("webauthn.get", "webauthn.create"),
            valid.replace("YWJj", ""),
            valid.replace("YWJj", "a+b"),
            valid.replace("false", "true"),
            valid.replace("false", "null"),
        ] {
            assert!(sign(rp, &bad, &origin, true).is_err(), "{bad}");
        }
        let assertion = sign(rp, &valid, &origin, true).unwrap();
        assert_eq!(assertion.credential_id, id);
        let auth = passkey::b64url_decode(&assertion.authenticator_data_b64url).unwrap();
        assert_eq!(&auth[32..], &[0x05, 0, 0, 0, 1]);
    }

    #[test]
    fn adversarial_limits_argon2_p_cost_keychain_gate_and_passkey_sign_count() {
        let dir = private_tempdir();
        let vp = dir.path().join("limits.passvault");
        let path_str = vp.to_string_lossy().to_string();

        // S1: Argon2 m*t*p > MAX_WORK_KIB rejected (256 MiB * 2 * 2 = 1024 MiB-passes > 512)
        let mut hdr = vec![0u8; crypto::HEADER_LEN + 32];
        hdr[0..4].copy_from_slice(crypto::MAGIC);
        hdr[4] = crypto::FORMAT_VERSION;
        hdr[5..9].copy_from_slice(&(256 * 1024u32).to_le_bytes());
        hdr[9..13].copy_from_slice(&2u32.to_le_bytes());
        hdr[13..17].copy_from_slice(&2u32.to_le_bytes());
        assert!(crypto::parse_header(&hdr).is_err());

        // S1/S7: Master password > 1024 bytes rejected
        assert!(matches!(
            VaultHandle::create(path_str.clone(), "A".repeat(1025)),
            Err(PassError::InvalidInput(_))
        ));

        let h = VaultHandle::create(path_str.clone(), STRONG_PW.into()).unwrap();

        // S2: Keychain export requires current master password verification
        assert!(matches!(
            h.export_key_for_keychain("wrong-password".into()),
            Err(PassError::InvalidPassword)
        ));
        assert_eq!(
            h.export_key_for_keychain(STRONG_PW.into()).unwrap().len(),
            32
        );

        // C10: merge_encrypted_vault rejects oversized payload before decryption
        let oversized = vec![0u8; (storage::MAX_VAULT_BYTES as usize) + 1];
        assert!(matches!(
            h.merge_encrypted_vault(oversized),
            Err(PassError::InvalidInput(_))
        ));

        // S3: Entry field length & NUL limits enforced
        let bad_draft = EntryDraft {
            title: "x".repeat(257),
            subtitle: "".into(),
            category: "".into(),
            folder: "".into(),
            username: "u".into(),
            password: "p".into(),
            website: "example.com".into(),
            extra_websites: vec![],
            totp_secret: "".into(),
            notes: "".into(),
        };
        assert!(matches!(
            h.add_entry(bad_draft),
            Err(PassError::InvalidInput(_))
        ));

        let nul_draft = EntryDraft {
            title: "ok\0bad".into(),
            subtitle: "".into(),
            category: "".into(),
            folder: "".into(),
            username: "u".into(),
            password: "p".into(),
            website: "example.com".into(),
            extra_websites: vec![],
            totp_secret: "".into(),
            notes: "".into(),
        };
        assert!(matches!(
            h.add_entry(nul_draft),
            Err(PassError::InvalidInput(_))
        ));

        // C4 + C5: Passkey sign_count increments monotonically and persists across reopen
        let created = h
            .create_passkey(
                "github.com".into(),
                "GitHub".into(),
                "dXNlcg".into(),
                "mxwq".into(),
                "Max".into(),
                vec![],
                true,
            )
            .unwrap();
        let att_auth = passkey::b64url_decode(&created.authenticator_data_b64url).unwrap();
        assert_eq!(att_auth[32], 0x45); // UP|UV|AT, BE=0, BS=0

        let cd = passkey::b64url_encode(
            br#"{"type":"webauthn.get","challenge":"YWJjMTIz","origin":"https://github.com","crossOrigin":false}"#,
        );
        let a1 = h
            .sign_passkey(
                created.credential_id.clone(),
                "github.com".into(),
                cd.clone(),
                true,
            )
            .unwrap();
        let ad1 = passkey::b64url_decode(&a1.authenticator_data_b64url).unwrap();
        assert_eq!(ad1[32], 0x05);
        assert_eq!(u32::from_be_bytes(ad1[33..37].try_into().unwrap()), 1);
        h.lock();

        let h_reopen = VaultHandle::open_with_password(path_str, STRONG_PW.into()).unwrap();
        let a2 = h_reopen
            .sign_passkey(created.credential_id, "github.com".into(), cd, false)
            .unwrap();
        let ad2 = passkey::b64url_decode(&a2.authenticator_data_b64url).unwrap();
        assert_eq!(ad2[32], 0x01);
        assert_eq!(u32::from_be_bytes(ad2[33..37].try_into().unwrap()), 2);
    }

    #[test]
    fn secret_boundary_summaries_and_field_scoped_reads() {
        let dir = private_tempdir();
        let vp = dir.path().join("secret_boundary.passvault");
        let path_str = vp.to_string_lossy().to_string();

        let h = VaultHandle::create(path_str, STRONG_PW.into()).unwrap();
        let entry = h
            .add_entry(EntryDraft {
                title: "GitHub".into(),
                subtitle: "personal".into(),
                category: "DEV".into(),
                folder: "Work".into(),
                username: "mxwq".into(),
                password: "SuperSecretPassword!987".into(),
                website: "github.com".into(),
                extra_websites: vec!["gist.github.com".into()],
                totp_secret: "JBSWY3DPEHPK3PXP".into(),
                notes: "recovery-codes-private".into(),
            })
            .unwrap();

        // Summaries must never serialize secret fields.
        let summaries = h.list_entry_summaries(String::new()).unwrap();
        assert_eq!(summaries.len(), 1);
        let summary_json = serde_json::to_string(&summaries[0]).unwrap();
        assert!(!summary_json.contains("SuperSecretPassword!987"));
        assert!(!summary_json.contains("JBSWY3DPEHPK3PXP"));
        assert!(!summary_json.contains("recovery-codes-private"));
        assert!(summaries[0].has_totp);

        // Field-scoped reads work for active entry.
        let mut secret = h.get_entry_secret(entry.id.clone()).unwrap();
        assert_eq!(secret.username, "mxwq");
        assert_eq!(secret.password, "SuperSecretPassword!987");
        assert_eq!(secret.notes, "recovery-codes-private");
        secret.zeroize_all();

        let totp = h.get_entry_totp(entry.id.clone()).unwrap();
        assert_eq!(totp.code.len(), 6);

        // Duplicate credential lookup returns summary without secrets.
        let dup = h
            .find_entry_by_credentials("mxwq".into(), "SuperSecretPassword!987".into(), None)
            .unwrap()
            .expect("should match existing credentials");
        assert_eq!(dup.id, entry.id);
        assert!(h
            .find_entry_by_credentials(
                "mxwq".into(),
                "SuperSecretPassword!987".into(),
                Some(entry.id.clone())
            )
            .unwrap()
            .is_none());

        // Move folder without exposing secrets.
        let moved = h
            .move_entry_to_folder(entry.id.clone(), "Personal".into())
            .unwrap();
        assert_eq!(moved.folder, "Personal");

        // Deleted entry must reject all field-scoped reads.
        h.delete_entry(entry.id.clone()).unwrap();
        assert!(matches!(
            h.get_entry_summary(entry.id.clone()),
            Err(PassError::EntryNotFound)
        ));
        assert!(matches!(
            h.get_entry_secret(entry.id.clone()),
            Err(PassError::EntryNotFound)
        ));
        assert!(matches!(
            h.get_entry_totp(entry.id.clone()),
            Err(PassError::EntryNotFound)
        ));

        // Locked handle must reject field-scoped reads.
        h.lock();
        assert!(matches!(
            h.get_entry_secret(entry.id.clone()),
            Err(PassError::Locked)
        ));
        assert!(matches!(h.get_entry_totp(entry.id), Err(PassError::Locked)));
    }

    #[test]
    fn password_rotation_removes_legacy_backup_and_creates_no_bak() {
        let dir = private_tempdir();
        let vp = dir.path().join("rotate.passvault");
        let bak = dir.path().join("rotate.passvault.bak");
        let path_str = vp.to_string_lossy().to_string();

        let h = VaultHandle::create(path_str.clone(), STRONG_PW.into()).unwrap();
        let _ = h
            .add_entry(EntryDraft {
                title: "Bank".into(),
                subtitle: "main".into(),
                category: "FINANCE".into(),
                folder: "".into(),
                username: "owner".into(),
                password: "OldVaultSecret!99".into(),
                website: "bank.example".into(),
                extra_websites: vec![],
                totp_secret: "".into(),
                notes: "".into(),
            })
            .unwrap();
        assert!(!bak.exists());

        // Simulate a legacy .bak left from an older version before rotating password.
        std::fs::copy(&vp, &bak).unwrap();
        assert!(bak.exists());

        h.change_master_password(STRONG_PW.into(), STRONG_PW_2.into())
            .unwrap();
        assert!(
            !bak.exists(),
            "Legacy .bak must be purged on password rotation"
        );

        // Plaintext JSON export sets 0600 permissions and works only with current password.
        let json_export = dir.path().join("explicit-export.json");
        assert!(matches!(
            h.export_json_backup(STRONG_PW.into(), json_export.to_string_lossy().to_string()),
            Err(PassError::InvalidPassword)
        ));
        h.export_json_backup(
            STRONG_PW_2.into(),
            json_export.to_string_lossy().to_string(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = std::fs::symlink_metadata(&json_export).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(!bak.exists());
    }

    #[test]
    fn schema_version_defaults_and_rejects_future_versions() {
        let legacy = br#"{"vault_id":"v1","entries":[],"passkeys":[],"folders":[]}"#;
        let decoded = VaultHandle::decode_vault_payload(legacy).unwrap();
        assert_eq!(decoded.schema_version, models::CURRENT_SCHEMA_VERSION);

        let future = br#"{"schema_version":99,"vault_id":"v1","entries":[]}"#;
        assert!(matches!(
            VaultHandle::decode_vault_payload(future),
            Err(PassError::Serialization(_))
        ));
    }

    #[test]
    fn merge_encrypted_vault_with_password_handles_rotated_backup() {
        let dir = private_tempdir();
        let vp = dir.path().join("vault.passvault");
        let backup = dir.path().join("old.passvault");
        let h = VaultHandle::create(vp.to_string_lossy().to_string(), STRONG_PW.into()).unwrap();
        let e = h
            .add_entry(EntryDraft {
                title: "Before Rotation".into(),
                subtitle: "".into(),
                category: "LOGIN".into(),
                folder: "".into(),
                username: "alice".into(),
                password: "pw1".into(),
                website: "https://example.com".into(),
                extra_websites: vec![],
                totp_secret: "".into(),
                notes: "".into(),
            })
            .unwrap();
        h.export_encrypted_backup(backup.to_string_lossy().to_string())
            .unwrap();

        // Rotate password and delete the entry in current vault.
        h.change_master_password(STRONG_PW.into(), STRONG_PW_2.into())
            .unwrap();
        let backup_bytes = std::fs::read(&backup).unwrap();

        // Direct merge fails with InvalidPassword because key/salt changed.
        assert!(matches!(
            h.merge_encrypted_vault(backup_bytes.clone()),
            Err(PassError::InvalidPassword)
        ));
        // Password-based merge succeeds even across rotation.
        let changed = h
            .merge_encrypted_vault_with_password(backup_bytes, STRONG_PW.into())
            .unwrap();
        assert_eq!(changed, 0);
        assert!(h
            .list_entry_summaries("".into())
            .unwrap()
            .iter()
            .any(|x| x.id == e.id));
    }

    #[test]
    fn storage_creates_private_pass_subdir_under_permissive_parent() {
        let outer = tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Simulate Android noBackupFilesDir (e.g. 0771/0755) where core creates `pass/` as 0700.
            std::fs::set_permissions(outer.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let pass_dir = outer.path().join("pass");
        let vault_path = pass_dir.join("vault.passvault");
        let path_str = vault_path.to_string_lossy().to_string();

        let h = VaultHandle::create(path_str.clone(), STRONG_PW.into()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let dir_mode = std::fs::symlink_metadata(&pass_dir).unwrap().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            let file_mode = std::fs::symlink_metadata(&vault_path).unwrap().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
        }
        h.lock();
        let reopened = VaultHandle::open_with_password(path_str, STRONG_PW.into()).unwrap();
        assert!(reopened.is_unlocked());
    }

    #[test]
    fn folder_tombstones_merge_delete_rename_recreate_and_legacy_compat() {
        let dir = private_tempdir();
        let path_a = dir.path().join("a.passvault").to_string_lossy().to_string();
        let path_b = dir.path().join("b.passvault").to_string_lossy().to_string();

        let a = VaultHandle::create(path_a.clone(), STRONG_PW.into()).unwrap();
        let key = a.export_key_for_keychain(STRONG_PW.into()).unwrap();
        a.create_folder("Work/Cloud".into()).unwrap();
        a.create_folder("Banking/Cards".into()).unwrap();
        let _ = a
            .add_entry(EntryDraft {
                title: "Card".into(),
                subtitle: "".into(),
                category: "FINANCE".into(),
                folder: "Banking/Cards".into(),
                username: "u".into(),
                password: "p".into(),
                website: "bank.example".into(),
                extra_websites: vec![],
                totp_secret: "".into(),
                notes: "".into(),
            })
            .unwrap();

        // Clone vault A -> B
        std::fs::copy(&path_a, &path_b).unwrap();
        let b = VaultHandle::open_with_key(path_b.clone(), key).unwrap();

        // Delete Work on A and rename Banking -> Finance on A
        a.delete_folder("Work".into()).unwrap();
        a.rename_folder("Banking".into(), "Finance".into()).unwrap();
        assert_eq!(
            a.list_folders().unwrap(),
            vec!["Finance".to_string(), "Finance/Cards".to_string()]
        );

        // Merge B -> A: deleted Work and old Banking must NOT resurrect
        let b_bytes = b.export_encrypted_bytes().unwrap();
        assert_eq!(a.merge_encrypted_vault(b_bytes).unwrap(), 0);
        assert_eq!(
            a.list_folders().unwrap(),
            vec!["Finance".to_string(), "Finance/Cards".to_string()]
        );

        // Merge A -> B: B receives deletion and rename tombstones
        let a_bytes = a.export_encrypted_bytes().unwrap();
        assert!(b.merge_encrypted_vault(a_bytes.clone()).unwrap() > 0);
        assert_eq!(
            b.list_folders().unwrap(),
            vec!["Finance".to_string(), "Finance/Cards".to_string()]
        );
        // Repeat merge is idempotent
        assert_eq!(b.merge_encrypted_vault(a_bytes).unwrap(), 0);
        assert_eq!(
            a.merge_encrypted_vault(b.export_encrypted_bytes().unwrap())
                .unwrap(),
            0
        );

        // Recreate previously deleted folder Work on B -> revives on A after merge
        b.create_folder("Work".into()).unwrap();
        assert!(
            a.merge_encrypted_vault(b.export_encrypted_bytes().unwrap())
                .unwrap()
                > 0
        );
        assert_eq!(
            a.list_folders().unwrap(),
            vec![
                "Finance".to_string(),
                "Finance/Cards".to_string(),
                "Work".to_string()
            ]
        );

        // Backward compatibility with legacy payload (only `folders`, no `folder_records`)
        let legacy_json = br#"{"schema_version":1,"vault_id":"v-compat","entries":[],"passkeys":[],"folders":["LegacyDel","LegacyKeep"]}"#;
        let mut legacy: VaultPayload = serde_json::from_slice(legacy_json).unwrap();
        let mut modern = legacy.clone();
        modern.delete_folder_at("LegacyDel", 1000);
        assert_eq!(modern.all_folders(), vec!["LegacyKeep".to_string()]);

        // Merging legacy into modern does NOT resurrect LegacyDel
        assert_eq!(modern.merge(&legacy).unwrap(), 0);
        assert_eq!(modern.all_folders(), vec!["LegacyKeep".to_string()]);

        // Merging modern into legacy deletes LegacyDel and keeps LegacyKeep
        assert!(legacy.merge(&modern).unwrap() > 0);
        assert_eq!(legacy.all_folders(), vec!["LegacyKeep".to_string()]);

        // Parent deletion vs child creation timestamps + tombstone pruning
        let mut p1 = VaultPayload::new();
        p1.ensure_folder_at("Parent", 100);
        let mut p2 = p1.clone();
        p1.delete_folder_at("Parent", 200);
        p2.ensure_folder_at("Parent/OldSub", 150);
        p1.merge(&p2).unwrap();
        assert!(p1.all_folders().is_empty());

        let mut p3 = p1.clone();
        p3.ensure_folder_at("Parent/NewSub", 250);
        p1.merge(&p3).unwrap();
        assert_eq!(
            p1.all_folders(),
            vec!["Parent".to_string(), "Parent/NewSub".to_string()]
        );

        p1.delete_folder_at("Parent", 300);
        assert!(!p1.folder_records.is_empty());
        p1.prune_tombstones(300);
        assert!(p1.folder_records.is_empty());
    }

    #[test]
    fn folder_only_merge_persists_to_disk_without_entry_changes() {
        let dir = private_tempdir();
        let path_a = dir
            .path()
            .join("fa.passvault")
            .to_string_lossy()
            .to_string();
        let path_b = dir
            .path()
            .join("fb.passvault")
            .to_string_lossy()
            .to_string();

        let a = VaultHandle::create(path_a.clone(), STRONG_PW.into()).unwrap();
        let key = a.export_key_for_keychain(STRONG_PW.into()).unwrap();
        std::fs::copy(&path_a, &path_b).unwrap();
        let b = VaultHandle::open_with_key(path_b.clone(), key).unwrap();

        // Create an empty folder on A (no entries touched)
        a.create_folder("Travel".into()).unwrap();
        let changed = b
            .merge_encrypted_vault(a.export_encrypted_bytes().unwrap())
            .unwrap();
        assert_eq!(changed, 1);

        // Must actually be written to disk, not just in memory
        b.lock();
        let b_reopened = VaultHandle::open_with_password(path_b.clone(), STRONG_PW.into()).unwrap();
        assert_eq!(
            b_reopened.list_folders().unwrap(),
            vec!["Travel".to_string()]
        );

        // Delete empty folder on A -> merge into B -> persists to disk
        a.delete_folder("Travel".into()).unwrap();
        let del_changed = b_reopened
            .merge_encrypted_vault(a.export_encrypted_bytes().unwrap())
            .unwrap();
        assert_eq!(del_changed, 1);
        b_reopened.lock();
        let b_reopened2 = VaultHandle::open_with_password(path_b, STRONG_PW.into()).unwrap();
        assert!(b_reopened2.list_folders().unwrap().is_empty());
    }

    #[test]
    fn merge_remote_reports_pulled_and_local_ahead_accurately() {
        let dir = private_tempdir();
        let path_a = dir
            .path()
            .join("ra.passvault")
            .to_string_lossy()
            .to_string();
        let path_b = dir
            .path()
            .join("rb.passvault")
            .to_string_lossy()
            .to_string();

        let a = VaultHandle::create(path_a.clone(), STRONG_PW.into()).unwrap();
        let key = a.export_key_for_keychain(STRONG_PW.into()).unwrap();
        std::fs::copy(&path_a, &path_b).unwrap();
        let b = VaultHandle::open_with_key(path_b.clone(), key).unwrap();

        // 1. Identical state: pulled=0, local_ahead=false (no redundant PUT)
        let r0 = a.merge_remote(b.export_encrypted_bytes().unwrap()).unwrap();
        assert_eq!(
            r0,
            MergeRemoteResult {
                pulled: 0,
                local_ahead: false
            }
        );

        // 2. Server-only change (on B): A pulls it, local_ahead=false (no PUT back)
        b.add_entry(EntryDraft {
            title: "ServerOnly".into(),
            subtitle: "".into(),
            category: "LOGIN".into(),
            folder: "RemoteFolder".into(),
            username: "u".into(),
            password: "p".into(),
            website: "remote.example".into(),
            extra_websites: vec![],
            totp_secret: "".into(),
            notes: "".into(),
        })
        .unwrap();
        let r1 = a.merge_remote(b.export_encrypted_bytes().unwrap()).unwrap();
        assert_eq!(r1.pulled, 2); // 1 entry + 1 folder
        assert!(!r1.local_ahead);

        // Repeat merge with same state: still pulled=0, local_ahead=false
        let r1_repeat = a.merge_remote(b.export_encrypted_bytes().unwrap()).unwrap();
        assert_eq!(
            r1_repeat,
            MergeRemoteResult {
                pulled: 0,
                local_ahead: false
            }
        );

        // 3. Local-only folder change on A: pulled=0, local_ahead=true (needs PUT)
        a.create_folder("LocalOnly".into()).unwrap();
        let r2 = a.merge_remote(b.export_encrypted_bytes().unwrap()).unwrap();
        assert_eq!(
            r2,
            MergeRemoteResult {
                pulled: 0,
                local_ahead: true
            }
        );

        // 4. Diverged changes on both sides: pulled>0 AND local_ahead=true
        b.add_entry(EntryDraft {
            title: "AnotherRemote".into(),
            subtitle: "".into(),
            category: "LOGIN".into(),
            folder: "".into(),
            username: "u2".into(),
            password: "p2".into(),
            website: "other.example".into(),
            extra_websites: vec![],
            totp_secret: "".into(),
            notes: "".into(),
        })
        .unwrap();
        let r3 = a.merge_remote(b.export_encrypted_bytes().unwrap()).unwrap();
        assert_eq!(r3.pulled, 1);
        assert!(r3.local_ahead);

        // After A pushes merged blob to B, both agree with pulled=0, local_ahead=false
        let b_after = b.merge_remote(a.export_encrypted_bytes().unwrap()).unwrap();
        assert_eq!(b_after.pulled, 1); // LocalOnly folder
        assert!(!b_after.local_ahead);
        let a_final = a.merge_remote(b.export_encrypted_bytes().unwrap()).unwrap();
        assert_eq!(
            a_final,
            MergeRemoteResult {
                pulled: 0,
                local_ahead: false
            }
        );
    }

    #[test]
    fn password_rotation_key_epoch_and_offline_merge_on_second_device() {
        let dir = private_tempdir();
        let path_mac = dir
            .path()
            .join("mac.passvault")
            .to_string_lossy()
            .to_string();
        let path_phone = dir
            .path()
            .join("phone.passvault")
            .to_string_lossy()
            .to_string();

        let mac = VaultHandle::create(path_mac.clone(), STRONG_PW.into()).unwrap();
        assert_eq!(mac.get_key_epoch().unwrap(), 0);
        mac.add_entry(EntryDraft {
            title: "Initial".into(),
            subtitle: "".into(),
            category: "LOGIN".into(),
            folder: "".into(),
            username: "u0".into(),
            password: "p0".into(),
            website: "init.example".into(),
            extra_websites: vec![],
            totp_secret: "".into(),
            notes: "".into(),
        })
        .unwrap();

        let phone = VaultHandle::import_remote_vault(
            path_phone.clone(),
            mac.export_encrypted_bytes().unwrap(),
            STRONG_PW.into(),
        )
        .unwrap();
        assert_eq!(phone.get_key_epoch().unwrap(), 0);
        assert_eq!(phone.get_vault_id().unwrap(), mac.get_vault_id().unwrap());

        // Phone makes an offline edit while Mac rotates master password
        phone
            .add_entry(EntryDraft {
                title: "PhoneOffline".into(),
                subtitle: "".into(),
                category: "LOGIN".into(),
                folder: "Mobile".into(),
                username: "mob".into(),
                password: "mob-pw".into(),
                website: "mobile.example".into(),
                extra_websites: vec![],
                totp_secret: "".into(),
                notes: "".into(),
            })
            .unwrap();
        let old_phone_bytes = phone.export_encrypted_bytes().unwrap();

        mac.change_master_password(STRONG_PW.into(), STRONG_PW_2.into())
            .unwrap();
        assert_eq!(mac.get_key_epoch().unwrap(), 1);
        mac.add_entry(EntryDraft {
            title: "MacAfterRotate".into(),
            subtitle: "".into(),
            category: "LOGIN".into(),
            folder: "".into(),
            username: "mac".into(),
            password: "mac-pw".into(),
            website: "mac.example".into(),
            extra_websites: vec![],
            totp_secret: "".into(),
            notes: "".into(),
        })
        .unwrap();
        let mac_rotated_bytes = mac.export_encrypted_bytes().unwrap();

        // Phone cannot merge rotated bytes with old key
        assert!(matches!(
            phone.merge_remote(mac_rotated_bytes.clone()),
            Err(PassError::InvalidPassword)
        ));
        // Wrong new password is rejected without damaging phone state
        assert!(matches!(
            phone.merge_remote_with_new_password(mac_rotated_bytes.clone(), "wrong-pw".into()),
            Err(PassError::InvalidPassword)
        ));
        assert_eq!(phone.get_key_epoch().unwrap(), 0);

        // Adopting new password merges Mac changes AND keeps PhoneOffline (local_ahead=true)
        let rot = phone
            .merge_remote_with_new_password(mac_rotated_bytes, STRONG_PW_2.into())
            .unwrap();
        assert_eq!(rot.pulled, 1); // MacAfterRotate
        assert!(rot.local_ahead); // PhoneOffline + Mobile folder
        assert_eq!(phone.get_key_epoch().unwrap(), 1);

        // Phone now opens only with new password on disk
        phone.lock();
        assert!(VaultHandle::open_with_password(path_phone.clone(), STRONG_PW.into()).is_err());
        let phone = VaultHandle::open_with_password(path_phone, STRONG_PW_2.into()).unwrap();
        let titles: Vec<String> = phone
            .list_entry_summaries(String::new())
            .unwrap()
            .into_iter()
            .map(|e| e.title)
            .collect();
        assert_eq!(titles, vec!["Initial", "MacAfterRotate", "PhoneOffline"]);

        // Phone pushes re-encrypted blob -> Mac merges cleanly
        let mac_res = mac
            .merge_remote(phone.export_encrypted_bytes().unwrap())
            .unwrap();
        assert_eq!(mac_res.pulled, 2); // PhoneOffline + Mobile folder
        assert!(!mac_res.local_ahead);

        // Attempting to roll back key_epoch via old blob is rejected
        assert!(matches!(
            mac.merge_remote_with_new_password(old_phone_bytes, STRONG_PW.into()),
            Err(PassError::KeyEpochMismatch)
        ));
    }

    #[test]
    fn import_remote_vault_validates_before_writing_and_creates_private_dir() {
        let outer = tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(outer.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let src_dir = private_tempdir();
        let src_path = src_dir.path().join("src.passvault");
        let src =
            VaultHandle::create(src_path.to_string_lossy().to_string(), STRONG_PW.into()).unwrap();
        let bytes = src.export_encrypted_bytes().unwrap();

        let dest_dir = outer.path().join("pass");
        let dest_path = dest_dir.join("vault.passvault");
        let dest_str = dest_path.to_string_lossy().to_string();

        // Wrong password or corrupted bytes must fail without creating vault file
        assert!(matches!(
            VaultHandle::import_remote_vault(dest_str.clone(), bytes.clone(), "wrong-pw".into()),
            Err(PassError::InvalidPassword)
        ));
        assert!(!dest_path.exists());
        assert!(matches!(
            VaultHandle::import_remote_vault(dest_str.clone(), vec![1, 2, 3, 4], STRONG_PW.into()),
            Err(PassError::InvalidPassword)
        ));
        assert!(!dest_path.exists());

        // Valid import creates `pass/` as 0700 and `vault.passvault` as 0600
        let imported =
            VaultHandle::import_remote_vault(dest_str.clone(), bytes.clone(), STRONG_PW.into())
                .unwrap();
        assert!(imported.is_unlocked());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                std::fs::symlink_metadata(&dest_dir).unwrap().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::symlink_metadata(&dest_path).unwrap().mode() & 0o777,
                0o600
            );
        }

        // Refuses to overwrite existing vault
        assert!(matches!(
            VaultHandle::import_remote_vault(dest_str, bytes, STRONG_PW.into()),
            Err(PassError::AlreadyExists)
        ));
    }

    #[test]
    fn export_encrypted_bytes_produces_fresh_ciphertext_without_temp_files() {
        let dir = private_tempdir();
        let vault_path = dir.path().join("mem.passvault");
        let path_str = vault_path.to_string_lossy().to_string();

        let h = VaultHandle::create(path_str, STRONG_PW.into()).unwrap();
        let _ = h
            .add_entry(EntryDraft {
                title: "InMemory".into(),
                subtitle: "".into(),
                category: "LOGIN".into(),
                folder: "Work".into(),
                username: "user".into(),
                password: "SecretPassword!123".into(),
                website: "example.com".into(),
                extra_websites: vec![],
                totp_secret: "".into(),
                notes: "".into(),
            })
            .unwrap();

        let files_before: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();

        let bytes1 = h.export_encrypted_bytes().unwrap();
        let bytes2 = h.export_encrypted_bytes().unwrap();
        assert_ne!(bytes1, bytes2, "Each export must use a fresh random nonce");

        let files_after: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(files_before, files_after);

        // Merging own exported bytes is valid and a no-op
        assert_eq!(h.merge_encrypted_vault(bytes1).unwrap(), 0);

        h.lock();
        assert!(matches!(h.export_encrypted_bytes(), Err(PassError::Locked)));
    }
}
