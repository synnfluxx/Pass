use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const MAX_TITLE_CHARS: usize = 256;
pub const MAX_SUBTITLE_CHARS: usize = 256;
pub const MAX_CATEGORY_CHARS: usize = 128;
pub const MAX_FOLDER_CHARS: usize = 160;
pub const MAX_USERNAME_CHARS: usize = 512;
pub const MAX_PASSWORD_CHARS: usize = 4096;
pub const MAX_WEBSITE_CHARS: usize = 2048;
pub const MAX_EXTRA_WEBSITES: usize = 20;
pub const MAX_TOTP_CHARS: usize = 2048;
pub const MAX_NOTES_CHARS: usize = 32_768;

fn check_field(name: &str, value: &str, max_chars: usize) -> Result<(), String> {
    if value.contains('\0') {
        return Err(format!("{name} contains an invalid NUL byte"));
    }
    if value.chars().count() > max_chars {
        return Err(format!(
            "{name} exceeds maximum length of {max_chars} characters"
        ));
    }
    Ok(())
}

pub fn validate_entry_draft(draft: &EntryDraft) -> Result<(), String> {
    check_field("title", &draft.title, MAX_TITLE_CHARS)?;
    check_field("subtitle", &draft.subtitle, MAX_SUBTITLE_CHARS)?;
    check_field("category", &draft.category, MAX_CATEGORY_CHARS)?;
    let norm_folder = normalize_folder_path(&draft.folder);
    check_field("folder", &norm_folder, MAX_FOLDER_CHARS)?;
    check_field("username", &draft.username, MAX_USERNAME_CHARS)?;
    check_field("password", &draft.password, MAX_PASSWORD_CHARS)?;
    check_field("website", &draft.website, MAX_WEBSITE_CHARS)?;
    if draft.extra_websites.len() > MAX_EXTRA_WEBSITES {
        return Err(format!(
            "extra_websites exceeds maximum of {MAX_EXTRA_WEBSITES} URLs"
        ));
    }
    for url in &draft.extra_websites {
        check_field("website", url, MAX_WEBSITE_CHARS)?;
    }
    check_field("totp_secret", &draft.totp_secret, MAX_TOTP_CHARS)?;
    check_field("notes", &draft.notes, MAX_NOTES_CHARS)?;
    Ok(())
}

pub fn validate_websites(primary: &str, extras: &[String]) -> Result<(), String> {
    check_field("website", primary, MAX_WEBSITE_CHARS)?;
    if extras.len() > MAX_EXTRA_WEBSITES {
        return Err(format!(
            "Too many websites (maximum {} total)",
            MAX_EXTRA_WEBSITES + 1
        ));
    }
    for url in extras {
        check_field("website", url, MAX_WEBSITE_CHARS)?;
    }
    Ok(())
}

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

impl VaultEntry {
    pub fn zeroize_all(&mut self) {
        self.id.zeroize();
        self.title.zeroize();
        self.subtitle.zeroize();
        self.category.zeroize();
        self.folder.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        self.website.zeroize();
        for w in &mut self.extra_websites {
            w.zeroize();
        }
        self.extra_websites.clear();
        self.totp_secret.zeroize();
        self.notes.zeroize();
    }
}

impl EntryDraft {
    pub fn zeroize_all(&mut self) {
        self.title.zeroize();
        self.subtitle.zeroize();
        self.category.zeroize();
        self.folder.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        self.website.zeroize();
        for w in &mut self.extra_websites {
            w.zeroize();
        }
        self.extra_websites.clear();
        self.totp_secret.zeroize();
        self.notes.zeroize();
    }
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

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, uniffi::Record)]
pub struct EntrySecret {
    pub id: String,
    pub username: String,
    pub password: String,
    pub totp_secret: String,
    pub notes: String,
}

impl EntrySecret {
    pub fn zeroize_all(&mut self) {
        self.id.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        self.totp_secret.zeroize();
        self.notes.zeroize();
    }
}

impl fmt::Debug for EntrySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntrySecret")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("totp_secret", &"[REDACTED]")
            .field("notes", &"[REDACTED]")
            .finish()
    }
}

impl From<&VaultEntry> for EntrySecret {
    fn from(e: &VaultEntry) -> Self {
        Self {
            id: e.id.clone(),
            username: e.username.clone(),
            password: e.password.clone(),
            totp_secret: e.totp_secret.clone(),
            notes: e.notes.clone(),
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

pub const CURRENT_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct MergeRemoteResult {
    pub pulled: u32,
    pub local_ahead: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderRecord {
    pub path: String,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
    #[serde(default)]
    pub revision: u64,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultPayload {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub vault_id: String,
    #[serde(default)]
    pub key_epoch: u64,
    pub entries: Vec<VaultEntry>,
    #[serde(default)]
    pub passkeys: Vec<PasskeyRecord>,
    #[serde(default)]
    pub folders: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folder_records: Vec<FolderRecord>,
}

impl fmt::Debug for VaultPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPayload")
            .field("schema_version", &self.schema_version)
            .field("vault_id", &self.vault_id)
            .field("key_epoch", &self.key_epoch)
            .field("entries_count", &self.entries.len())
            .field("passkeys_count", &self.passkeys.len())
            .field("folders_count", &self.folders.len())
            .field("folder_records_count", &self.folder_records.len())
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

fn folder_ancestors(norm: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut acc = String::new();
    for seg in norm.split('/') {
        if seg.is_empty() {
            continue;
        }
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        out.push(acc.clone());
    }
    out
}

fn folder_lww_key(r: &FolderRecord) -> (i64, u64, bool) {
    (r.updated_at, r.revision, r.deleted_at.is_some())
}

impl VaultPayload {
    pub fn new() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            vault_id: uuid::Uuid::new_v4().to_string(),
            key_epoch: 0,
            entries: Vec::new(),
            passkeys: Vec::new(),
            folders: Vec::new(),
            folder_records: Vec::new(),
        }
    }

    fn hydrate_legacy_folders(&mut self) {
        let mut existing_keys: HashSet<String> = self
            .folder_records
            .iter()
            .map(|r| normalize_folder_path(&r.path).to_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        for raw in &self.folders {
            let norm = normalize_folder_path(raw);
            for anc in folder_ancestors(&norm) {
                let key = anc.to_lowercase();
                if existing_keys.insert(key) {
                    self.folder_records.push(FolderRecord {
                        path: anc,
                        updated_at: 0,
                        deleted_at: None,
                        revision: 0,
                    });
                }
            }
        }
    }

    fn sync_legacy_folders(&mut self) {
        self.folder_records.sort_by_key(|r| r.path.to_lowercase());
        self.folders = self
            .folder_records
            .iter()
            .filter(|r| r.deleted_at.is_none())
            .map(|r| r.path.clone())
            .collect();
    }

    fn materialize_folder_map(&self) -> HashMap<String, FolderRecord> {
        let mut map: HashMap<String, FolderRecord> = HashMap::new();
        for rec in &self.folder_records {
            let norm = normalize_folder_path(&rec.path);
            if norm.is_empty() {
                continue;
            }
            let key = norm.to_lowercase();
            let normalized_rec = FolderRecord {
                path: norm,
                updated_at: rec.updated_at,
                deleted_at: rec.deleted_at,
                revision: rec.revision,
            };
            match map.get_mut(&key) {
                Some(existing) => {
                    if folder_lww_key(&normalized_rec) > folder_lww_key(existing) {
                        *existing = normalized_rec;
                    }
                }
                None => {
                    map.insert(key, normalized_rec);
                }
            }
        }
        // Backward compatibility with legacy vaults that only populated `folders: Vec<String>`.
        for raw in &self.folders {
            let norm = normalize_folder_path(raw);
            for anc in folder_ancestors(&norm) {
                let key = anc.to_lowercase();
                map.entry(key).or_insert_with(|| FolderRecord {
                    path: anc,
                    updated_at: 0,
                    deleted_at: None,
                    revision: 0,
                });
            }
        }
        map
    }

    pub fn ensure_folder(&mut self, name: &str) -> Option<String> {
        self.ensure_folder_at(name, 0)
    }

    pub fn ensure_folder_at(&mut self, name: &str, now: i64) -> Option<String> {
        let normalized = normalize_folder_path(name);
        if normalized.is_empty() {
            return None;
        }
        self.hydrate_legacy_folders();
        let mut current = String::new();
        for seg in normalized.split('/') {
            let candidate = if current.is_empty() {
                seg.to_string()
            } else {
                format!("{current}/{seg}")
            };
            let cand_key = candidate.to_lowercase();
            if let Some(rec) = self
                .folder_records
                .iter_mut()
                .find(|r| normalize_folder_path(&r.path).to_lowercase() == cand_key)
            {
                if rec.deleted_at.is_some() {
                    rec.path = candidate.clone();
                    rec.deleted_at = None;
                    rec.updated_at = now.max(rec.updated_at);
                    rec.revision = rec.revision.saturating_add(1);
                    current = candidate;
                } else {
                    current = normalize_folder_path(&rec.path);
                }
            } else {
                self.folder_records.push(FolderRecord {
                    path: candidate.clone(),
                    updated_at: now,
                    deleted_at: None,
                    revision: 1,
                });
                current = candidate;
            }
        }
        self.sync_legacy_folders();
        Some(current)
    }

    pub fn delete_folder_at(&mut self, name: &str, now: i64) {
        let target_norm = normalize_folder_path(name);
        if target_norm.is_empty() {
            return;
        }
        self.hydrate_legacy_folders();
        let mut to_delete: HashMap<String, String> = HashMap::new();
        for f in self.all_folders() {
            if folder_descendant_suffix(&f, &target_norm).is_some() {
                to_delete.entry(f.to_lowercase()).or_insert(f);
            }
        }
        for rec in &self.folder_records {
            let norm = normalize_folder_path(&rec.path);
            if rec.deleted_at.is_none() && folder_descendant_suffix(&norm, &target_norm).is_some() {
                to_delete.entry(norm.to_lowercase()).or_insert(norm);
            }
        }
        to_delete
            .entry(target_norm.to_lowercase())
            .or_insert(target_norm);

        for (key, path) in to_delete {
            if let Some(rec) = self
                .folder_records
                .iter_mut()
                .find(|r| normalize_folder_path(&r.path).to_lowercase() == key)
            {
                let ts = now.max(rec.updated_at);
                rec.deleted_at = Some(ts);
                rec.updated_at = ts;
                rec.revision = rec.revision.saturating_add(1);
            } else {
                self.folder_records.push(FolderRecord {
                    path,
                    updated_at: now,
                    deleted_at: Some(now),
                    revision: 1,
                });
            }
        }
        self.sync_legacy_folders();
    }

    pub fn rename_folder_at(&mut self, old_name: &str, new_name: &str, now: i64) -> String {
        let old_norm = normalize_folder_path(old_name);
        let new_norm = normalize_folder_path(new_name);
        if old_norm.is_empty() || new_norm.is_empty() {
            return new_norm;
        }
        self.hydrate_legacy_folders();
        let existing_all = self.all_folders();

        if old_norm.to_lowercase() == new_norm.to_lowercase() {
            let mut touched = false;
            for f in existing_all {
                if let Some(rest) = folder_descendant_suffix(&f, &old_norm) {
                    let mapped = if rest.is_empty() {
                        new_norm.clone()
                    } else {
                        format!("{new_norm}/{rest}")
                    };
                    let key = mapped.to_lowercase();
                    if let Some(rec) = self
                        .folder_records
                        .iter_mut()
                        .find(|r| normalize_folder_path(&r.path).to_lowercase() == key)
                    {
                        rec.path = mapped;
                        rec.deleted_at = None;
                        rec.updated_at = now.max(rec.updated_at);
                        rec.revision = rec.revision.saturating_add(1);
                    } else {
                        self.folder_records.push(FolderRecord {
                            path: mapped,
                            updated_at: now,
                            deleted_at: None,
                            revision: 1,
                        });
                    }
                    touched = true;
                }
            }
            if !touched {
                self.ensure_folder_at(&new_norm, now);
            } else {
                self.sync_legacy_folders();
            }
            return new_norm;
        }

        let mut mapped_new: Vec<String> = Vec::new();
        for f in existing_all {
            if let Some(rest) = folder_descendant_suffix(&f, &old_norm) {
                let mapped = if rest.is_empty() {
                    new_norm.clone()
                } else {
                    format!("{new_norm}/{rest}")
                };
                mapped_new.push(mapped);
            }
        }

        self.delete_folder_at(&old_norm, now);
        self.ensure_folder_at(&new_norm, now);
        for m in mapped_new {
            self.ensure_folder_at(&m, now);
        }
        self.sync_legacy_folders();
        new_norm
    }

    pub fn all_folders(&self) -> Vec<String> {
        let mut seen: HashMap<String, String> = HashMap::new();
        let tombstoned: HashSet<String> = self
            .folder_records
            .iter()
            .filter(|r| r.deleted_at.is_some())
            .map(|r| normalize_folder_path(&r.path).to_lowercase())
            .collect();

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
        for rec in &self.folder_records {
            if rec.deleted_at.is_none() {
                add_with_ancestors(&rec.path);
            }
        }
        for folder in &self.folders {
            let norm = normalize_folder_path(folder);
            if !tombstoned.contains(&norm.to_lowercase()) {
                add_with_ancestors(&norm);
            }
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
        self.folder_records.retain(|f| match f.deleted_at {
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
                    let local_key = (local.updated_at, local.revision, local.deleted_at.is_some());
                    if remote_key > local_key
                        || (remote_key == local_key
                            && remote_entry != local
                            && remote_entry.title > local.title)
                    {
                        local.zeroize_all();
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
                    let local_key = (local.updated_at, local.revision, local.deleted_at.is_some());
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

        let mut local_folders = self.materialize_folder_map();
        let remote_folders = remote.materialize_folder_map();
        let mut folder_changed = 0usize;

        for (key, remote_rec) in remote_folders {
            match local_folders.get_mut(&key) {
                Some(local_rec) => {
                    let rk = folder_lww_key(&remote_rec);
                    let lk = folder_lww_key(local_rec);
                    if rk > lk
                        || (rk == lk
                            && remote_rec.path != local_rec.path
                            && remote_rec.path > local_rec.path)
                    {
                        *local_rec = remote_rec;
                        folder_changed += 1;
                    }
                }
                None => {
                    local_folders.insert(key, remote_rec);
                    folder_changed += 1;
                }
            }
        }

        // Resolve parent/child tombstones deterministically so deleting a parent removes
        // older concurrently created subfolders, while creating a newer subfolder revives ancestors.
        let mut keys: Vec<String> = local_folders.keys().cloned().collect();
        keys.sort_by_key(|k| (k.matches('/').count(), k.clone()));
        for key in keys {
            let Some(rec) = local_folders.get(&key).cloned() else {
                continue;
            };
            if rec.deleted_at.is_some() {
                continue;
            }
            let ancestors = folder_ancestors(&rec.path);
            if ancestors.len() <= 1 {
                continue;
            }
            let mut suppress_child: Option<(i64, u64)> = None;
            let mut revive_ancestors: Vec<String> = Vec::new();
            for anc_path in &ancestors[..ancestors.len() - 1] {
                let anc_key = anc_path.to_lowercase();
                if let Some(anc_rec) = local_folders.get(&anc_key) {
                    if let Some(del_ts) = anc_rec.deleted_at {
                        if (del_ts, anc_rec.revision) >= (rec.updated_at, rec.revision) {
                            let candidate = (del_ts, anc_rec.revision);
                            if suppress_child.map_or(true, |cur| candidate > cur) {
                                suppress_child = Some(candidate);
                            }
                        } else {
                            revive_ancestors.push(anc_key);
                        }
                    }
                }
            }
            if let Some((del_ts, anc_rev)) = suppress_child {
                if let Some(child_rec) = local_folders.get_mut(&key) {
                    child_rec.deleted_at = Some(del_ts);
                    child_rec.updated_at = del_ts;
                    child_rec.revision = child_rec.revision.max(anc_rev);
                    folder_changed += 1;
                }
            } else {
                for anc_key in revive_ancestors {
                    if let Some(anc_rec) = local_folders.get_mut(&anc_key) {
                        anc_rec.deleted_at = None;
                        anc_rec.updated_at = rec.updated_at;
                        anc_rec.revision = anc_rec.revision.max(rec.revision);
                        folder_changed += 1;
                    }
                }
            }
        }

        if folder_changed > 0 {
            self.folder_records = local_folders.into_values().collect();
            self.sync_legacy_folders();
            changed += folder_changed;
        }

        if remote.key_epoch > self.key_epoch {
            self.key_epoch = remote.key_epoch;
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
        self.vault_id.zeroize();
        for entry in &mut self.entries {
            entry.zeroize_all();
        }
        for folder in &mut self.folders {
            folder.zeroize();
        }
        for rec in &mut self.folder_records {
            rec.path.zeroize();
        }
        self.entries.clear();
        self.passkeys.clear();
        self.folders.clear();
        self.folder_records.clear();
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

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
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
        self.id.zeroize();
        self.credential_id.zeroize();
        self.rp_id.zeroize();
        self.rp_name.zeroize();
        self.user_id.zeroize();
        self.user_name.zeroize();
        self.user_display_name.zeroize();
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
