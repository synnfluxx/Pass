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

use crate::crypto::{KdfParams, KEY_LEN};
use crate::import_csv::ImportSummary;
use crate::models::{
    EntryDraft, EntrySummary, PasskeyAssertion, PasskeyCreation, PasskeySummary, PasswordOptions,
    PasswordStrength, TotpCode, VaultEntry, VaultPayload,
};
use crate::storage::FileStamp;

uniffi::setup_scaffolding!();

const TOMBSTONE_TTL_SECS: i64 = 90 * 86400;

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
}

struct UnlockedState {
    key: Zeroizing<[u8; KEY_LEN]>,
    kdf: KdfParams,
    payload: VaultPayload,
    disk_stamp: Option<FileStamp>,
    opened_lock_epoch: u64,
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
        strength::validate_master_password(&master_password)
            .map_err(PassError::WeakPassword)?;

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
        let epoch = storage::read_lock_epoch(&path_buf);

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
        let path_buf = PathBuf::from(&path);
        let (raw, stamp, epoch) = {
            let _flock = storage::acquire_lock(&path_buf, false)
                .map_err(|e| PassError::Storage(e.to_string()))?;
            let (raw, stamp) = Self::read_vault_file(&path_buf)?;
            let epoch = storage::read_lock_epoch(&path_buf);
            (raw, stamp, epoch)
        };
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
        let (raw, stamp, epoch) = {
            let _flock = storage::acquire_lock(&path_buf, false)
                .map_err(|e| PassError::Storage(e.to_string()))?;
            let (raw, stamp) = Self::read_vault_file(&path_buf)?;
            let epoch = storage::read_lock_epoch(&path_buf);
            (raw, stamp, epoch)
        };
        let (kdf, _) = crypto::parse_header(&raw).map_err(|_| PassError::InvalidPassword)?;

        let mut key_arr = Zeroizing::new([0u8; KEY_LEN]);
        key_arr.copy_from_slice(&raw_key);
        Self::decrypt_and_build(path_buf, &raw, key_arr, kdf, Some(stamp), epoch)
    }

    /// Re-encrypts the vault with a brand new Argon2id salt/params and master password,
    /// and bumps the global lock epoch so companion processes (pass-nmh, Safari) immediately lock.
    pub fn change_master_password(
        &self,
        current_password: String,
        new_password: String,
    ) -> Result<(), PassError> {
        let current_password = Zeroizing::new(current_password);
        let new_password = Zeroizing::new(new_password);
        strength::validate_master_password(&new_password).map_err(PassError::WeakPassword)?;

        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

        // Verify current_password matches the active derived key (constant-time comparison).
        let check_key = crypto::derive_key(&current_password, &st.kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
        if !ct_eq(&*check_key, &*st.key) {
            return Err(PassError::InvalidPassword);
        }

        let new_kdf = KdfParams::generate_default();
        let new_key = crypto::derive_key(&new_password, &new_kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;

        let plaintext = Zeroizing::new(
            serde_json::to_vec(&st.payload)
                .map_err(|e| PassError::Serialization(e.to_string()))?,
        );
        let encrypted = crypto::encrypt_vault(&plaintext, &new_key, &new_kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
        let stamp = storage::write_atomic_with_stamp(&self.path, &encrypted)
            .map_err(|e| PassError::Storage(e.to_string()))?;

        st.key = new_key;
        st.kdf = new_kdf;
        st.disk_stamp = Some(stamp);
        drop(_flock);

        // Bump lock epoch so extensions holding the old key lock immediately; keep this handle synced.
        if let Ok(new_epoch) = storage::bump_lock_epoch(&self.path) {
            st.opened_lock_epoch = new_epoch;
        }
        Ok(())
    }

    /// Exports an atomic, freshly encrypted `.passvault` backup to `dest_path` (mode 0600).
    pub fn export_encrypted_backup(&self, dest_path: String) -> Result<(), PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        self.try_sync_shared(st);

        let plaintext = Zeroizing::new(
            serde_json::to_vec(&st.payload)
                .map_err(|e| PassError::Serialization(e.to_string()))?,
        );
        let encrypted = crypto::encrypt_vault(&plaintext, &st.key, &st.kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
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
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        self.try_sync_shared(st);

        let check_key = crypto::derive_key(&current_password, &st.kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
        if !ct_eq(&*check_key, &*st.key) {
            return Err(PassError::InvalidPassword);
        }

        let export = serde_json::json!({
            "vault_id": st.payload.vault_id,
            "exported_at": now_unix(),
            "entries": st.payload.active_entries(),
            "passkeys": st.payload.active_passkeys(),
        });
        let json_bytes = Zeroizing::new(
            serde_json::to_vec_pretty(&export)
                .map_err(|e| PassError::Serialization(e.to_string()))?,
        );
        storage::write_atomic_export(&PathBuf::from(dest_path), &json_bytes)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn export_derived_key(&self) -> Result<Vec<u8>, PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        Ok(st.key.to_vec())
    }

    pub fn lock(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    /// Locks this handle AND increments the global lock epoch file so pass-nmh and Safari immediately lock too.
    pub fn lock_all_sessions(&self) {
        self.lock();
        let _ = storage::bump_lock_epoch(&self.path);
    }

    pub fn is_unlocked(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::require_unlocked_checked(&self.path, &mut guard).is_ok()
    }

    pub fn sync_from_disk(&self) -> Result<bool, PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, false)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)
    }

    pub fn list_entries(&self) -> Result<Vec<VaultEntry>, PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        self.try_sync_shared(st);
        let mut entries = st.payload.active_entries();
        entries.sort_by_cached_key(|e| e.title.to_lowercase());
        Ok(entries)
    }

    pub fn list_entry_summaries(&self, query: String) -> Result<Vec<EntrySummary>, PassError> {
        let q = query.trim().to_lowercase();
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        self.try_sync_shared(st);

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

    pub fn get_entry(&self, id: String) -> Result<VaultEntry, PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        self.try_sync_shared(st);
        st.payload
            .entries
            .iter()
            .find(|e| e.id == id && e.deleted_at.is_none())
            .cloned()
            .ok_or(PassError::EntryNotFound)
    }

    pub fn search_entries(&self, query: String) -> Result<Vec<VaultEntry>, PassError> {
        let q = query.trim().to_lowercase();
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        self.try_sync_shared(st);

        let mut matched: Vec<VaultEntry> = st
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
            .cloned()
            .collect();
        matched.sort_by_cached_key(|e| e.title.to_lowercase());
        Ok(matched)
    }

    pub fn add_entry(&self, draft: EntryDraft) -> Result<VaultEntry, PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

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
            password: draft.password,
            website,
            extra_websites,
            totp_secret: draft.totp_secret.trim().to_string(),
            notes: draft.notes,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            revision: 1,
        };

        let prev_folders = st.payload.folders.clone();
        if !folder_name.is_empty() {
            st.payload.ensure_folder(&folder_name);
        }
        st.payload.entries.push(entry.clone());
        if let Err(err) = self.write_state_locked(st) {
            if let Some(mut popped) = st.payload.entries.pop() {
                popped.password.zeroize();
                popped.totp_secret.zeroize();
                popped.notes.zeroize();
            }
            st.payload.folders = prev_folders;
            return Err(err);
        }
        Ok(entry)
    }

    pub fn update_entry(&self, id: String, draft: EntryDraft) -> Result<VaultEntry, PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

        let idx = st
            .payload
            .entries
            .iter()
            .position(|e| e.id == id && e.deleted_at.is_none())
            .ok_or(PassError::EntryNotFound)?;

        let mut backup = st.payload.entries[idx].clone();
        let prev_folders = st.payload.folders.clone();
        let folder_name = models::normalize_folder_path(&draft.folder);
        let (website, extra_websites) =
            models::normalize_websites(&draft.website, &draft.extra_websites);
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
            entry.password = draft.password;
            entry.website = website;
            entry.extra_websites = extra_websites;
            entry.totp_secret = draft.totp_secret.trim().to_string();
            entry.notes = draft.notes;
            entry.updated_at = now_unix().max(entry.updated_at);
            entry.revision = entry.revision.saturating_add(1);
        }
        if !folder_name.is_empty() {
            st.payload.ensure_folder(&folder_name);
        }

        if let Err(err) = self.write_state_locked(st) {
            st.payload.entries[idx].password.zeroize();
            st.payload.entries[idx].totp_secret.zeroize();
            st.payload.entries[idx].notes.zeroize();
            st.payload.entries[idx] = backup;
            st.payload.folders = prev_folders;
            return Err(err);
        }
        backup.password.zeroize();
        backup.totp_secret.zeroize();
        backup.notes.zeroize();
        Ok(st.payload.entries[idx].clone())
    }

    pub fn delete_entry(&self, id: String) -> Result<(), PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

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
            entry.password.zeroize();
            entry.password.clear();
            entry.totp_secret.zeroize();
            entry.totp_secret.clear();
            entry.notes.zeroize();
            entry.notes.clear();
            entry.username.clear();
            entry.website.clear();
            entry.extra_websites.clear();
            entry.title.clear();
            entry.subtitle.clear();
            entry.folder.clear();
            entry.deleted_at = Some(now);
            entry.updated_at = now;
            entry.revision = entry.revision.saturating_add(1);
        }

        if let Err(err) = self.write_state_locked(st) {
            st.payload.entries[idx] = backup;
            return Err(err);
        }
        backup.password.zeroize();
        backup.totp_secret.zeroize();
        backup.notes.zeroize();
        Ok(())
    }

    pub fn add_websites_to_entry(
        &self,
        id: String,
        websites: Vec<String>,
    ) -> Result<VaultEntry, PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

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

        if new_primary == st.payload.entries[idx].website
            && new_extras == st.payload.entries[idx].extra_websites
        {
            return Ok(st.payload.entries[idx].clone());
        }

        let backup = st.payload.entries[idx].clone();
        {
            let entry = &mut st.payload.entries[idx];
            entry.website = new_primary;
            entry.extra_websites = new_extras;
            entry.updated_at = now_unix().max(entry.updated_at);
            entry.revision = entry.revision.saturating_add(1);
        }

        if let Err(err) = self.write_state_locked(st) {
            st.payload.entries[idx] = backup;
            return Err(err);
        }
        Ok(st.payload.entries[idx].clone())
    }

    pub fn list_folders(&self) -> Result<Vec<String>, PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        Ok(st.payload.all_folders())
    }

    pub fn create_folder(&self, name: String) -> Result<String, PassError> {
        let normalized = models::normalize_folder_path(&name);
        if normalized.is_empty() {
            return Err(PassError::InvalidInput("Folder name cannot be empty".into()));
        }
        if normalized.chars().count() > 160 {
            return Err(PassError::InvalidInput("Folder path is too long".into()));
        }

        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

        let prev_folders = st.payload.folders.clone();
        let created = st
            .payload
            .ensure_folder(&normalized)
            .ok_or_else(|| PassError::InvalidInput("Folder name cannot be empty".into()))?;

        if st.payload.folders != prev_folders {
            if let Err(err) = self.write_state_locked(st) {
                st.payload.folders = prev_folders;
                return Err(err);
            }
        }
        Ok(created)
    }

    pub fn rename_folder(&self, old_name: String, new_name: String) -> Result<String, PassError> {
        let old_norm = models::normalize_folder_path(&old_name);
        let new_norm = models::normalize_folder_path(&new_name);
        if old_norm.is_empty() || new_norm.is_empty() {
            return Err(PassError::InvalidInput("Folder name cannot be empty".into()));
        }
        if new_norm.chars().count() > 160 {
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
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

        let prev_folders = st.payload.folders.clone();
        let prev_entries = st.payload.entries.clone();

        let existing_all = st.payload.all_folders();
        let mut rebuilt: Vec<String> = Vec::new();
        for f in existing_all {
            let mapped = match models::folder_descendant_suffix(&f, &old_norm) {
                Some("") => new_norm.clone(),
                Some(rest) => format!("{new_norm}/{rest}"),
                None => f,
            };
            if !rebuilt
                .iter()
                .any(|x| x.to_lowercase() == mapped.to_lowercase())
            {
                rebuilt.push(mapped);
            }
        }
        st.payload.folders = rebuilt;
        st.payload.ensure_folder(&new_norm);

        let now = now_unix();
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
            return Err(PassError::InvalidInput("Source folder cannot be empty".into()));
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
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

        let prev_folders = st.payload.folders.clone();
        let prev_entries = st.payload.entries.clone();

        st.payload.folders.retain(|f| {
            let norm = models::normalize_folder_path(f);
            models::folder_descendant_suffix(&norm, &target_norm).is_none()
        });

        let now = now_unix();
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
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

        let prev_entries = st.payload.entries.clone();
        let prev_folders = st.payload.folders.clone();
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
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

        let prev_entries = st.payload.entries.clone();
        let prev_passkeys = st.payload.passkeys.clone();
        let prev_folders = st.payload.folders.clone();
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
                return Err(err);
            }
        }
        Ok(summary)
    }

    pub fn merge_encrypted_vault(&self, remote_bytes: Vec<u8>) -> Result<u32, PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

        let plaintext = crypto::decrypt_vault(&remote_bytes, &st.key)
            .map_err(|_| PassError::InvalidPassword)?;
        let remote_payload: VaultPayload = serde_json::from_slice(&plaintext)
            .map_err(|e| PassError::Serialization(e.to_string()))?;
        let changed = st
            .payload
            .merge(&remote_payload)
            .map_err(|_| PassError::VaultMismatch)?;
        if changed > 0 {
            self.write_state_locked(st)?;
        }
        Ok(changed as u32)
    }

    pub fn list_passkeys(&self) -> Result<Vec<PasskeySummary>, PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        self.try_sync_shared(st);
        let mut list = st.payload.active_passkeys();
        list.sort_by(|a, b| a.rp_id.cmp(&b.rp_id).then_with(|| a.user_name.cmp(&b.user_name)));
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
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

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
        let rp = rp_id.trim().to_lowercase();
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

        let idx = st
            .payload
            .passkeys
            .iter()
            .position(|p| p.deleted_at.is_none() && p.credential_id == credential_id && p.rp_id == rp)
            .ok_or(PassError::EntryNotFound)?;

        let assertion = passkey::sign_assertion(
            &st.payload.passkeys[idx],
            0,
            &client_data_json_b64url,
            user_verified,
        )
        .map_err(PassError::Passkey)?;

        let old_updated = st.payload.passkeys[idx].updated_at;
        let old_rev = st.payload.passkeys[idx].revision;
        st.payload.passkeys[idx].updated_at = now_unix().max(old_updated);
        st.payload.passkeys[idx].revision = old_rev.saturating_add(1);

        if let Err(err) = self.write_state_locked(st) {
            st.payload.passkeys[idx].updated_at = old_updated;
            st.payload.passkeys[idx].revision = old_rev;
            return Err(err);
        }
        Ok(assertion)
    }

    pub fn delete_passkey(&self, id: String) -> Result<(), PassError> {
        let mut guard = self.lock_state()?;
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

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
        let st = Self::require_unlocked_checked(&self.path, &mut guard)?;
        let _flock = storage::acquire_lock(&self.path, true)
            .map_err(|e| PassError::Storage(e.to_string()))?;
        self.merge_disk_if_changed_locked(st)?;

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

        for (title, subtitle, category, folder, username, password, website, totp_secret, ts) in samples {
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
    fn lock_state(&self) -> Result<MutexGuard<'_, Option<UnlockedState>>, PassError> {
        self.state.lock().map_err(|_| PassError::Locked)
    }

    fn require_unlocked_checked<'a>(
        path: &PathBuf,
        guard: &'a mut Option<UnlockedState>,
    ) -> Result<&'a mut UnlockedState, PassError> {
        let should_lock = match guard.as_ref() {
            Some(st) => storage::read_lock_epoch(path) > st.opened_lock_epoch,
            None => return Err(PassError::Locked),
        };
        if should_lock {
            *guard = None;
            return Err(PassError::Locked);
        }
        guard.as_mut().ok_or(PassError::Locked)
    }

    fn read_vault_file(path: &PathBuf) -> Result<(Vec<u8>, FileStamp), PassError> {
        storage::read_file_with_stamp(path).map_err(|e| match e {
            storage::StorageError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
                PassError::NotFound
            }
            other => PassError::Storage(other.to_string()),
        })
    }

    fn decrypt_and_build(
        path: PathBuf,
        raw: &[u8],
        key: Zeroizing<[u8; KEY_LEN]>,
        kdf: KdfParams,
        disk_stamp: Option<FileStamp>,
        opened_lock_epoch: u64,
    ) -> Result<Self, PassError> {
        let plaintext =
            crypto::decrypt_vault(raw, &key).map_err(|_| PassError::InvalidPassword)?;
        let payload: VaultPayload = serde_json::from_slice(&plaintext)
            .map_err(|e| PassError::Serialization(e.to_string()))?;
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

    fn try_sync_shared(&self, st: &mut UnlockedState) {
        if let Ok(_flock) = storage::acquire_lock(&self.path, false) {
            let _ = self.merge_disk_if_changed_locked(st);
        }
    }

    fn merge_disk_if_changed_locked(&self, st: &mut UnlockedState) -> Result<bool, PassError> {
        let current_stamp = storage::file_stamp(&self.path);
        if current_stamp.is_none() || current_stamp == st.disk_stamp {
            return Ok(false);
        }
        let (raw, stamp) = Self::read_vault_file(&self.path)?;
        let plaintext =
            crypto::decrypt_vault(&raw, &st.key).map_err(|_| PassError::InvalidPassword)?;
        let disk_payload: VaultPayload = serde_json::from_slice(&plaintext)
            .map_err(|e| PassError::Serialization(e.to_string()))?;
        let changed = st
            .payload
            .merge(&disk_payload)
            .map_err(|_| PassError::VaultMismatch)?;
        st.disk_stamp = Some(stamp);
        Ok(changed > 0)
    }

    fn write_state_locked(&self, st: &mut UnlockedState) -> Result<(), PassError> {
        let cutoff = now_unix().saturating_sub(TOMBSTONE_TTL_SECS);
        st.payload.prune_tombstones(cutoff);
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&st.payload)
                .map_err(|e| PassError::Serialization(e.to_string()))?,
        );
        let encrypted = crypto::encrypt_vault(&plaintext, &st.key, &st.kdf)
            .map_err(|e| PassError::Crypto(e.to_string()))?;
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

    #[test]
    fn roundtrip_create_change_password_backup_and_lock_epoch() {
        let dir = tempdir().unwrap();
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
        let companion = VaultHandle::open_with_password(path_str.clone(), STRONG_PW.into()).unwrap();
        assert!(companion.is_unlocked());
        handle.lock_all_sessions();
        assert!(!companion.is_unlocked());
        assert!(matches!(companion.list_entries(), Err(PassError::Locked)));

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
        let with_new = VaultHandle::open_with_password(path_str.clone(), STRONG_PW_2.into()).unwrap();
        assert_eq!(with_new.get_entry(created.id.clone()).unwrap().title, "Framer");

        // Rolling .bak was created automatically
        assert!(dir.path().join("test.passvault.bak").exists());

        with_new.delete_entry(created.id).unwrap();
        assert!(with_new.list_entries().unwrap().is_empty());
    }

    #[test]
    fn tampered_ciphertext_and_kdf_bounds_are_rejected() {
        let dir = tempdir().unwrap();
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
        let dir = tempdir().unwrap();
        let path = dir.path().join("shared.passvault").to_string_lossy().to_string();

        let app = VaultHandle::create(path.clone(), STRONG_PW.into()).unwrap();
        let key = app.export_derived_key().unwrap();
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
        assert_eq!(nmh.list_entries().unwrap().len(), 1);
    }

    #[test]
    fn lww_merge_checks_vault_id_and_merges_same_vault() {
        let dir = tempdir().unwrap();
        let path_a = dir.path().join("a.passvault").to_string_lossy().to_string();
        let path_b = dir.path().join("b.passvault").to_string_lossy().to_string();
        let path_c = dir.path().join("c.passvault").to_string_lossy().to_string();

        let a = VaultHandle::create(path_a.clone(), STRONG_PW.into()).unwrap();
        let key = a.export_derived_key().unwrap();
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
        assert_eq!(a.merge_encrypted_vault(b_bytes).unwrap(), 1);
        assert_eq!(a.list_entries().unwrap().len(), 2);

        // Distinct vault_id must be rejected even if encrypted with same key
        let _c = VaultHandle::create(path_c.clone(), STRONG_PW.into()).unwrap();
        let c_bytes = std::fs::read(&path_c).unwrap();
        assert!(a.merge_encrypted_vault(c_bytes).is_err());
    }

    #[test]
    fn folders_create_rename_delete_persist() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("folders.passvault").to_string_lossy().to_string();

        let h = VaultHandle::create(path.clone(), STRONG_PW.into()).unwrap();
        assert!(h.list_folders().unwrap().is_empty());

        let created = h.create_folder("  Banking  ".into()).unwrap();
        assert_eq!(created, "Banking");
        assert_eq!(h.list_folders().unwrap(), vec!["Banking".to_string()]);

        // Persists across lock/reopen even when empty
        h.lock();
        let reopened = VaultHandle::open_with_password(path.clone(), STRONG_PW.into()).unwrap();
        assert_eq!(reopened.list_folders().unwrap(), vec!["Banking".to_string()]);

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
        assert_eq!(reopened.list_folders().unwrap(), vec!["Finance".to_string()]);
        assert_eq!(reopened.list_entries().unwrap()[0].folder, "Finance");

        reopened.delete_folder("Finance".into()).unwrap();
        assert!(reopened.list_folders().unwrap().is_empty());
        let remaining = reopened.list_entries().unwrap();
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
        let to_root = reopened.move_folder("Personal/Cloud".into(), "".into()).unwrap();
        assert_eq!(to_root, "Cloud");

        // Extra websites deduplication and append
        let updated = reopened
            .add_websites_to_entry(
                entry.id.clone(),
                vec!["bank.example".into(), "app.bank.example".into(), "  pay.bank.example ".into()],
            )
            .unwrap();
        assert_eq!(updated.website, "bank.example");
        assert_eq!(
            updated.extra_websites,
            vec!["app.bank.example".to_string(), "pay.bank.example".to_string()]
        );
    }
}
