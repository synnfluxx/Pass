use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, uniffi::Record)]
pub struct VaultEntry {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub category: String,
    #[serde(default)]
    pub folder: String,
    pub username: String,
    pub password: String,
    pub website: String,
    #[serde(default)]
    pub extra_websites: Vec<String>,
    #[serde(default)]
    pub totp_secret: String,
    pub notes: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
    pub revision: u64,
}

impl fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultEntry")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("folder", &self.folder)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("totp_secret", &"[REDACTED]")
            .field("notes", &"[REDACTED]")
            .field("revision", &self.revision)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, uniffi::Record)]
pub struct EntrySummary {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub category: String,
    pub folder: String,
    pub username: String,
    pub website: String,
    #[serde(default)]
    pub extra_websites: Vec<String>,
    pub has_totp: bool,
    pub updated_at: i64,
}

impl From<&VaultEntry> for EntrySummary {
    fn from(e: &VaultEntry) -> Self {
        Self {
            id: e.id.clone(),
            title: e.title.clone(),
            subtitle: e.subtitle.clone(),
            category: e.category.clone(),
            folder: e.folder.clone(),
            username: e.username.clone(),
            website: e.website.clone(),
            extra_websites: e.extra_websites.clone(),
            has_totp: !e.totp_secret.trim().is_empty(),
            updated_at: e.updated_at,
        }
    }
}

#[derive(Clone, uniffi::Record)]
pub struct EntryDraft {
    pub title: String,
    pub subtitle: String,
    pub category: String,
    pub folder: String,
    pub username: String,
    pub password: String,
    pub website: String,
    pub extra_websites: Vec<String>,
    pub totp_secret: String,
    pub notes: String,
}

pub fn normalize_websites(primary: &str, extras: &[String]) -> (String, Vec<String>) {
    let mut seen: Vec<String> = Vec::new();
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let lower = trimmed.to_lowercase();
        if !seen.iter().any(|s| s.to_lowercase() == lower) {
            seen.push(trimmed.to_string());
        }
    };
    push_unique(primary);
    for w in extras {
        push_unique(w);
    }
    if seen.is_empty() {
        (String::new(), Vec::new())
    } else {
        let first = seen.remove(0);
        (first, seen)
    }
}

impl fmt::Debug for EntryDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryDraft")
            .field("title", &self.title)
            .field("folder", &self.folder)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("totp_secret", &"[REDACTED]")
            .field("notes", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VaultPayload {
    pub vault_id: String,
    pub entries: Vec<VaultEntry>,
    #[serde(default)]
    pub passkeys: Vec<PasskeyRecord>,
    #[serde(default)]
    pub folders: Vec<String>,
}

impl fmt::Debug for VaultPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPayload")
            .field("vault_id", &self.vault_id)
            .field("entries_count", &self.entries.len())
            .field("passkeys_count", &self.passkeys.len())
            .field("folders_count", &self.folders.len())
            .finish()
    }
}

pub fn normalize_folder_path(raw: &str) -> String {
    raw.split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

pub fn folder_descendant_suffix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let p_lower = path.to_lowercase();
    let pref_lower = prefix.to_lowercase();
    if p_lower == pref_lower {
        return Some("");
    }
    let with_slash = format!("{pref_lower}/");
    if p_lower.starts_with(&with_slash) {
        // Walk char boundaries on `path` matching `prefix`'s char count + 1 ('/')
        let skip_chars = prefix.chars().count() + 1;
        if let Some((byte_idx, _)) = path.char_indices().nth(skip_chars) {
            return Some(&path[byte_idx..]);
        }
        return Some("");
    }
    None
}

impl VaultPayload {
    pub fn new() -> Self {
        Self {
            vault_id: uuid::Uuid::new_v4().to_string(),
            entries: Vec::new(),
            passkeys: Vec::new(),
            folders: Vec::new(),
        }
    }

    pub fn ensure_folder(&mut self, name: &str) -> Option<String> {
        let normalized = normalize_folder_path(name);
        if normalized.is_empty() {
            return None;
        }
        let mut current = String::new();
        for seg in normalized.split('/') {
            let candidate = if current.is_empty() {
                seg.to_string()
            } else {
                format!("{current}/{seg}")
            };
            if let Some(existing) = self
                .folders
                .iter()
                .find(|f| normalize_folder_path(f).to_lowercase() == candidate.to_lowercase())
                .cloned()
            {
                current = normalize_folder_path(&existing);
            } else {
                self.folders.push(candidate.clone());
                current = candidate;
            }
        }
        Some(current)
    }

    pub fn all_folders(&self) -> Vec<String> {
        let mut seen: HashMap<String, String> = HashMap::new();
        let mut add_with_ancestors = |raw: &str| {
            let norm = normalize_folder_path(raw);
            if norm.is_empty() {
                return;
            }
            let mut acc = String::new();
            for seg in norm.split('/') {
                if !acc.is_empty() {
                    acc.push('/');
                }
                acc.push_str(seg);
                seen.entry(acc.to_lowercase())
                    .or_insert_with(|| acc.clone());
            }
        };
        for folder in &self.folders {
            add_with_ancestors(folder);
        }
        for entry in &self.entries {
            if entry.deleted_at.is_none() {
                add_with_ancestors(&entry.folder);
            }
        }
        let mut list: Vec<String> = seen.into_values().collect();
        list.sort_by_key(|f| f.to_lowercase());
        list
    }

    pub fn active_entries(&self) -> Vec<VaultEntry> {
        self.entries
            .iter()
            .filter(|e| e.deleted_at.is_none())
            .cloned()
            .collect()
    }

    pub fn active_passkeys(&self) -> Vec<PasskeySummary> {
        self.passkeys
            .iter()
            .filter(|p| p.deleted_at.is_none())
            .map(PasskeySummary::from)
            .collect()
    }

    /// Removes soft-deleted tombstones older than `cutoff_unix` so the vault does not grow forever.
    pub fn prune_tombstones(&mut self, cutoff_unix: i64) {
        self.entries.retain(|e| match e.deleted_at {
            Some(ts) => ts > cutoff_unix,
            None => true,
        });
        self.passkeys.retain(|p| match p.deleted_at {
            Some(ts) => ts > cutoff_unix,
            None => true,
        });
    }

    /// Last-Write-Wins merge by UUID with `vault_id` verification and O(N+M) lookup.
    /// Compares `(updated_at, revision, deleted_at.is_some())` so newer wall-clock edits win across devices.
    pub fn merge(&mut self, remote: &VaultPayload) -> Result<usize, String> {
        if !self.vault_id.is_empty()
            && !remote.vault_id.is_empty()
            && self.vault_id != remote.vault_id
        {
            return Err("Vault ID mismatch: refusing to merge two unrelated vaults".into());
        }

        let mut changed = 0usize;

        let mut entry_idx: HashMap<String, usize> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.id.clone(), i))
            .collect();

        for remote_entry in &remote.entries {
            match entry_idx.get(&remote_entry.id).copied() {
                Some(idx) => {
                    let local = &mut self.entries[idx];
                    let remote_key = (
                        remote_entry.updated_at,
                        remote_entry.revision,
                        remote_entry.deleted_at.is_some(),
                    );
                    let local_key = (
                        local.updated_at,
                        local.revision,
                        local.deleted_at.is_some(),
                    );
                    if remote_key > local_key
                        || (remote_key == local_key
                            && remote_entry != local
                            && remote_entry.title > local.title)
                    {
                        local.password.zeroize();
                        local.totp_secret.zeroize();
                        local.notes.zeroize();
                        *local = remote_entry.clone();
                        changed += 1;
                    }
                }
                None => {
                    let new_idx = self.entries.len();
                    entry_idx.insert(remote_entry.id.clone(), new_idx);
                    self.entries.push(remote_entry.clone());
                    changed += 1;
                }
            }
        }

        let mut pk_idx: HashMap<String, usize> = self
            .passkeys
            .iter()
            .enumerate()
            .map(|(i, p)| (p.id.clone(), i))
            .collect();

        for remote_pk in &remote.passkeys {
            match pk_idx.get(&remote_pk.id).copied() {
                Some(idx) => {
                    let local = &mut self.passkeys[idx];
                    let remote_key = (
                        remote_pk.updated_at,
                        remote_pk.revision,
                        remote_pk.deleted_at.is_some(),
                    );
                    let local_key = (
                        local.updated_at,
                        local.revision,
                        local.deleted_at.is_some(),
                    );
                    if remote_key > local_key {
                        let max_count = local.sign_count.max(remote_pk.sign_count);
                        local.private_key_bytes.zeroize();
                        *local = remote_pk.clone();
                        local.sign_count = max_count;
                        changed += 1;
                    }
                }
                None => {
                    let new_idx = self.passkeys.len();
                    pk_idx.insert(remote_pk.id.clone(), new_idx);
                    self.passkeys.push(remote_pk.clone());
                    changed += 1;
                }
            }
        }

        for folder in &remote.folders {
            self.ensure_folder(folder);
        }

        Ok(changed)
    }
}

impl Default for VaultPayload {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        for entry in &mut self.entries {
            entry.password.zeroize();
            entry.totp_secret.zeroize();
            entry.notes.zeroize();
        }
        self.entries.clear();
        self.passkeys.clear();
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasswordOptions {
    pub length: u32,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasswordStrength {
    pub score: u8,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct TotpCode {
    pub code: String,
    pub remaining_seconds: u32,
    pub period: u32,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub id: String,
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: String,
    pub user_name: String,
    pub user_display_name: String,
    pub private_key_bytes: Vec<u8>,
    pub sign_count: u32,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
    pub revision: u64,
}

impl fmt::Debug for PasskeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyRecord")
            .field("id", &self.id)
            .field("rp_id", &self.rp_id)
            .field("user_name", &self.user_name)
            .field("private_key_bytes", &"[REDACTED]")
            .field("revision", &self.revision)
            .finish()
    }
}

impl Drop for PasskeyRecord {
    fn drop(&mut self) {
        self.private_key_bytes.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct PasskeySummary {
    pub id: String,
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_name: String,
    pub user_display_name: String,
    pub sign_count: u32,
    pub created_at: i64,
    pub updated_at: i64,
}

impl From<&PasskeyRecord> for PasskeySummary {
    fn from(r: &PasskeyRecord) -> Self {
        Self {
            id: r.id.clone(),
            credential_id: r.credential_id.clone(),
            rp_id: r.rp_id.clone(),
            rp_name: r.rp_name.clone(),
            user_name: r.user_name.clone(),
            user_display_name: r.user_display_name.clone(),
            sign_count: r.sign_count,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct PasskeyCreation {
    pub credential_id: String,
    pub attestation_object_b64url: String,
    pub authenticator_data_b64url: String,
    pub public_key_spki_b64url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct PasskeyAssertion {
    pub credential_id: String,
    pub authenticator_data_b64url: String,
    pub signature_b64url: String,
    pub user_handle_b64url: String,
}
