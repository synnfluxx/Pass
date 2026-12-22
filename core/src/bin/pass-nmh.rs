use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use pass_core::crypto::MAX_MASTER_PASSWORD_BYTES;
use pass_core::models::PasswordOptions;
use pass_core::passkey::{is_valid_dns_host, is_valid_rp_for_host, is_valid_rp_id};
use pass_core::{generate_secure_password, vault_exists, PassError, VaultHandle};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

const DEFAULT_IDLE_LOCK_MINUTES: u64 = 10;
const MAX_INPUT_BYTES: usize = 512 * 1024;
const MAX_OUTPUT_BYTES: usize = 1_000_000;

#[derive(Deserialize)]
struct SharedSettingsFile {
    #[serde(rename = "autoLockMinutes")]
    auto_lock_minutes: Option<u64>,
}

fn read_idle_lock_timeout(vault_path: &str) -> Option<Duration> {
    let settings_path = Path::new(vault_path)
        .parent()
        .map(|p| p.join("settings.json"));
    let minutes = settings_path
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|raw| serde_json::from_str::<SharedSettingsFile>(&raw).ok())
        .and_then(|s| s.auto_lock_minutes)
        .unwrap_or(DEFAULT_IDLE_LOCK_MINUTES);
    if minutes == 0 {
        None
    } else {
        Some(Duration::from_secs(minutes.saturating_mul(60)))
    }
}

#[derive(Deserialize)]
struct Request {
    #[serde(default)]
    id: Option<Value>,
    action: String,
    #[serde(default)]
    master_password: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    entry_id: Option<String>,
    #[serde(default)]
    field: Option<String>,
    #[serde(default)]
    length: Option<u32>,
    #[serde(default)]
    rp_id: Option<String>,
    #[serde(default)]
    origin_host: Option<String>,
    #[serde(default)]
    rp_name: Option<String>,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    user_display_name: Option<String>,
    #[serde(default)]
    credential_id: Option<String>,
    #[serde(default)]
    allow_credentials: Option<Vec<String>>,
    #[serde(default)]
    exclude_credentials: Option<Vec<String>>,
    #[serde(default)]
    client_data_json: Option<String>,
    #[serde(default)]
    user_verification: Option<String>,
}

impl Drop for Request {
    fn drop(&mut self) {
        if let Some(ref mut pw) = self.master_password {
            pw.zeroize();
        }
    }
}

#[derive(Serialize)]
struct Response {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<Value>,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'static str>,
}

#[derive(Serialize)]
struct EntrySummaryRow {
    id: String,
    title: String,
    subtitle: String,
    username: String,
    website: String,
    has_totp: bool,
    matched: bool,
}

struct Session {
    handle: Option<VaultHandle>,
    last_active_mono: Instant,
    last_active_wall: SystemTime,
}

impl Session {
    fn new() -> Self {
        Self {
            handle: None,
            last_active_mono: Instant::now(),
            last_active_wall: SystemTime::now(),
        }
    }

    fn enforce_lock_state(&mut self, vault_path: &str) {
        let Some(ref h) = self.handle else { return };
        let expired = match read_idle_lock_timeout(vault_path) {
            Some(timeout) => {
                self.last_active_mono.elapsed() >= timeout
                    || self
                        .last_active_wall
                        .elapsed()
                        .map(|d| d >= timeout)
                        .unwrap_or(false)
            }
            None => false,
        };
        if expired || !h.is_unlocked() {
            self.lock();
        }
    }

    fn touch(&mut self) {
        self.last_active_mono = Instant::now();
        self.last_active_wall = SystemTime::now();
    }

    fn lock(&mut self) {
        if let Some(h) = self.handle.take() {
            h.lock();
        }
        macos_clipboard::clear_immediately_if_owned();
    }

    fn lock_global(&mut self, vault_path: &str) -> Result<(), String> {
        macos_clipboard::clear_immediately_if_owned();
        if let Some(h) = self.handle.take() {
            h.lock_all_sessions().map_err(|e| e.to_string())?;
            return Ok(());
        }
        let p = Path::new(vault_path);
        if p.exists() {
            pass_core::storage::bump_lock_epoch(p).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn real_home_dir() -> Result<PathBuf, &'static str> {
    use std::ffi::{c_char, c_int, CStr};

    #[repr(C)]
    struct Passwd {
        pw_name: *const c_char,
        pw_passwd: *const c_char,
        pw_uid: u32,
        pw_gid: u32,
        pw_change: i64,
        pw_class: *const c_char,
        pw_gecos: *const c_char,
        pw_dir: *const c_char,
        pw_shell: *const c_char,
        pw_expire: i64,
        pw_fields: i32,
    }

    extern "C" {
        fn getuid() -> u32;
        fn getpwuid_r(
            uid: u32,
            pwd: *mut Passwd,
            buffer: *mut c_char,
            bufsize: usize,
            result: *mut *mut Passwd,
        ) -> c_int;
    }

    let mut pwd: Passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut Passwd = std::ptr::null_mut();
    let mut buf = vec![0u8; 16384];
    let rc = unsafe {
        getpwuid_r(
            getuid(),
            &mut pwd,
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
        return Err("Failed to resolve user home directory from passwd");
    }
    let dir = unsafe { CStr::from_ptr(pwd.pw_dir) }
        .to_str()
        .map_err(|_| "User home directory is not valid UTF-8")?;
    if dir.is_empty() {
        return Err("Empty user home directory");
    }
    Ok(PathBuf::from(dir))
}

#[cfg(not(target_os = "macos"))]
fn real_home_dir() -> Result<PathBuf, &'static str> {
    let home = std::env::var("HOME").unwrap_or_default();
    if home.is_empty() {
        return Err("HOME environment variable is not set");
    }
    Ok(PathBuf::from(home))
}

fn default_vault_path() -> Result<String, &'static str> {
    // Allow PASS_VAULT_PATH only in debug builds (for E2E tests). Release builds always use
    // the canonical OS-resolved Application Support vault path, ignoring env overrides.
    #[cfg(debug_assertions)]
    if let Ok(custom) = std::env::var("PASS_VAULT_PATH") {
        if !custom.is_empty() {
            return Ok(custom);
        }
    }

    let mut path = real_home_dir()?;
    path.push("Library/Application Support/Pass/vault.passvault");
    Ok(path.to_string_lossy().to_string())
}

fn sanitize_id(id: Option<Value>) -> Option<Value> {
    match id {
        Some(Value::Number(n)) => Some(Value::Number(n)),
        Some(Value::String(s)) if s.len() <= 64 => Some(Value::String(s)),
        _ => None,
    }
}

fn main() {
    let vault_path = match default_vault_path() {
        Ok(p) => p,
        Err(_) => return,
    };

    let session = Arc::new(Mutex::new(Session::new()));
    let watchdog_session = Arc::clone(&session);
    let watchdog_vault_path = vault_path.clone();
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(15));
        if let Ok(mut s) = watchdog_session.lock() {
            s.enforce_lock_state(&watchdog_vault_path);
        }
    });

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    while let Some(req_bytes) = read_message(&mut reader) {
        let resp = match serde_json::from_slice::<Request>(&req_bytes) {
            Ok(mut req) => handle_request(&mut req, &vault_path, &session),
            Err(_) => err_resp(None, "Invalid request payload"),
        };
        drop(req_bytes);

        if write_message(&mut writer, &resp).is_err() {
            break;
        }
    }

    if let Ok(mut s) = session.lock() {
        s.lock();
    };
}

fn validate_rp_with_optional_host(rp_id: &str, origin_host: Option<&str>) -> bool {
    if rp_id.len() > 253 {
        return false;
    }
    match origin_host {
        Some(host) if !host.is_empty() => is_valid_rp_for_host(rp_id, host),
        _ => is_valid_rp_id(rp_id),
    }
}

fn handle_request(
    req: &mut Request,
    vault_path: &str,
    session_arc: &Arc<Mutex<Session>>,
) -> Response {
    let id = sanitize_id(req.id.take());

    {
        let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
        s.enforce_lock_state(vault_path);
    }

    match req.action.as_str() {
        "status" => {
            let s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            ok_resp(
                id,
                serde_json::json!({
                    "vault_exists": vault_exists(vault_path.to_string()),
                    "unlocked": s.handle.is_some(),
                    "touch_id_supported": false,
                }),
            )
        }
        "unlock" => {
            let Some(pw) = req.master_password.take() else {
                return err_resp(id, "Missing master_password");
            };
            if pw.len() > MAX_MASTER_PASSWORD_BYTES {
                return err_resp(id, "Master password exceeds maximum length");
            }
            match VaultHandle::open_with_password(vault_path.to_string(), pw) {
                Ok(h) => {
                    let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
                    s.lock();
                    s.handle = Some(h);
                    s.touch();
                    ok_resp(id, serde_json::json!({ "unlocked": true }))
                }
                Err(PassError::NotFound) => err_resp(id, "Vault file not found"),
                Err(PassError::Storage(msg)) => err_resp(id, &format!("Storage error: {msg}")),
                Err(_) => err_resp(id, "Invalid master password"),
            }
        }
        "lock" => {
            let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(err) = s.lock_global(vault_path) {
                return err_resp(
                    id,
                    &format!("Locked locally, failed to bump global epoch: {err}"),
                );
            }
            ok_resp(id, serde_json::json!({ "unlocked": false }))
        }
        "copy_secret" => {
            let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            let Some(h) = s.handle.as_ref() else {
                return err_resp(id, "Vault is locked");
            };
            let Some(entry_id) = req.entry_id.as_ref().filter(|v| v.len() <= 64) else {
                return err_resp(id, "Invalid entry_id");
            };
            let field = req.field.as_deref().unwrap_or("");
            if field != "username" && field != "totp" {
                return err_resp(id, "Unsupported copy field (only username or totp allowed)");
            }
            if field == "totp" {
                match h.get_entry_totp(entry_id.clone()) {
                    Ok(totp) => {
                        s.touch();
                        let code = Zeroizing::new(totp.code);
                        match macos_clipboard::copy_secure(&code, true, 30) {
                            Ok(()) => ok_resp(
                                id,
                                serde_json::json!({
                                    "copied": true,
                                    "field": "totp",
                                    "remaining_seconds": totp.remaining_seconds,
                                    "clears_in_seconds": 30,
                                }),
                            ),
                            Err(msg) => err_resp(id, msg),
                        }
                    }
                    Err(PassError::Locked) => {
                        s.lock();
                        err_resp(id, "Vault is locked")
                    }
                    Err(PassError::EntryNotFound) => err_resp(id, "Entry not found"),
                    Err(PassError::InvalidTotp(msg)) => err_resp(id, &msg),
                    Err(_) => err_resp(id, "Failed to generate 2FA code"),
                }
            } else {
                match h.get_entry_summary(entry_id.clone()) {
                    Ok(summary) => {
                        s.touch();
                        match macos_clipboard::copy_secure(&summary.username, false, 0) {
                            Ok(()) => ok_resp(
                                id,
                                serde_json::json!({
                                    "copied": true,
                                    "field": "username",
                                }),
                            ),
                            Err(msg) => err_resp(id, msg),
                        }
                    }
                    Err(PassError::Locked) => {
                        s.lock();
                        err_resp(id, "Vault is locked")
                    }
                    Err(PassError::EntryNotFound) => err_resp(id, "Entry not found"),
                    Err(_) => err_resp(id, "Failed to read entry"),
                }
            }
        }
        "list" => {
            let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            let Some(h) = s.handle.as_ref() else {
                return err_resp(id, "Vault is locked");
            };
            let domain = normalize_host(req.domain.as_deref().unwrap_or(""));
            let query: String = req
                .query
                .as_deref()
                .unwrap_or("")
                .chars()
                .take(128)
                .collect();

            match h.list_entry_summaries(query) {
                Ok(entries) => {
                    s.touch();
                    let mut summaries: Vec<EntrySummaryRow> = entries
                        .into_iter()
                        .map(|e| {
                            let matched = hosts_match(&domain, &normalize_host(&e.website))
                                || e.extra_websites
                                    .iter()
                                    .any(|w| hosts_match(&domain, &normalize_host(w)));
                            EntrySummaryRow {
                                id: e.id,
                                title: e.title,
                                subtitle: e.subtitle,
                                username: e.username,
                                website: e.website,
                                has_totp: e.has_totp,
                                matched,
                            }
                        })
                        .collect();

                    summaries.sort_by_cached_key(|a| (!a.matched, a.title.to_lowercase()));
                    ok_resp(id, serde_json::json!({ "entries": summaries }))
                }
                Err(PassError::Locked) => {
                    s.lock();
                    err_resp(id, "Vault is locked")
                }
                Err(_) => err_resp(id, "Failed to list entries"),
            }
        }
        "get" => {
            let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            let Some(h) = s.handle.as_ref() else {
                return err_resp(id, "Vault is locked");
            };
            let Some(entry_id) = req.entry_id.as_ref().filter(|v| v.len() <= 64) else {
                return err_resp(id, "Invalid entry_id");
            };
            let summary = match h.get_entry_summary(entry_id.clone()) {
                Ok(m) => m,
                Err(PassError::Locked) => {
                    s.lock();
                    return err_resp(id, "Vault is locked");
                }
                Err(PassError::EntryNotFound) => return err_resp(id, "Entry not found"),
                Err(_) => return err_resp(id, "Failed to read entry"),
            };
            match h.get_entry_secret(entry_id.clone()) {
                Ok(mut secret) => {
                    let totp = if summary.has_totp {
                        h.get_entry_totp(entry_id.clone()).ok()
                    } else {
                        None
                    };
                    s.touch();
                    let resp = ok_resp(
                        id,
                        serde_json::json!({
                            "id": summary.id,
                            "title": summary.title,
                            "username": secret.username,
                            "password": secret.password,
                            "website": summary.website,
                            "totp": totp,
                        }),
                    );
                    secret.zeroize_all();
                    resp
                }
                Err(PassError::Locked) => {
                    s.lock();
                    err_resp(id, "Vault is locked")
                }
                Err(PassError::EntryNotFound) => err_resp(id, "Entry not found"),
                Err(_) => err_resp(id, "Failed to read entry"),
            }
        }
        "generate" => {
            let pw = generate_secure_password(PasswordOptions {
                length: req.length.unwrap_or(20).clamp(6, 128),
                uppercase: true,
                lowercase: true,
                digits: true,
                symbols: true,
            });
            ok_resp(id, serde_json::json!({ "password": pw }))
        }
        "passkey_list" => {
            let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            let Some(h) = s.handle.as_ref() else {
                return err_resp(id, "Vault is locked");
            };
            match h.list_passkeys() {
                Ok(passkeys) => {
                    s.touch();
                    ok_resp(id, serde_json::json!({ "passkeys": passkeys }))
                }
                Err(PassError::Locked) => {
                    s.lock();
                    err_resp(id, "Vault is locked")
                }
                Err(_) => err_resp(id, "Failed to list passkeys"),
            }
        }
        "unlock_touch_id" => err_resp(id, "Touch ID unlock is not supported in Chrome native host"),
        "passkey_validate_rp" => {
            let s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            if s.handle.is_none() {
                return err_resp(id, "Vault is locked");
            }
            let rp_id = req.rp_id.as_deref().unwrap_or("").trim().to_lowercase();
            if !validate_rp_with_optional_host(&rp_id, req.origin_host.as_deref()) {
                return err_resp(id, "Invalid rp_id (PSL rejected)");
            }
            if req.user_verification.as_deref() == Some("required") {
                return err_resp_code(id, "User verification required", "UserVerificationRequired");
            }
            ok_resp(id, serde_json::json!({ "valid": true, "rp_id": rp_id }))
        }
        "passkey_find" => {
            let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            let Some(h) = s.handle.as_ref() else {
                return err_resp(id, "Vault is locked");
            };
            let rp_id = req.rp_id.as_deref().unwrap_or("").trim().to_lowercase();
            if !validate_rp_with_optional_host(&rp_id, req.origin_host.as_deref()) {
                return err_resp(id, "Invalid rp_id (PSL rejected)");
            }
            if req.user_verification.as_deref() == Some("required") {
                // pass-nmh has no native biometric UI; fall back to browser/OS authenticator instead of faking UV=1.
                return err_resp_code(id, "User verification required", "UserVerificationRequired");
            }
            let allow: Vec<String> = req
                .allow_credentials
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .take(64)
                .filter(|c| c.len() <= 256)
                .cloned()
                .collect();
            match h.find_passkeys_for_rp(rp_id, allow) {
                Ok(passkeys) => {
                    s.touch();
                    ok_resp(id, serde_json::json!({ "passkeys": passkeys }))
                }
                Err(PassError::Locked) => {
                    s.lock();
                    err_resp(id, "Vault is locked")
                }
                Err(_) => err_resp(id, "Failed to query passkeys"),
            }
        }
        "passkey_create" => {
            let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            let Some(h) = s.handle.as_ref() else {
                return err_resp(id, "Vault is locked");
            };
            let rp_id = req.rp_id.as_deref().unwrap_or("").trim().to_lowercase();
            if !validate_rp_with_optional_host(&rp_id, req.origin_host.as_deref()) {
                return err_resp(id, "Invalid rp_id (PSL rejected)");
            }
            if req.user_verification.as_deref() == Some("required") {
                return err_resp_code(id, "User verification required", "UserVerificationRequired");
            }
            let rp_name: String = req
                .rp_name
                .as_deref()
                .unwrap_or(&rp_id)
                .chars()
                .take(256)
                .collect();
            let user_id: String = req
                .user_id
                .as_deref()
                .unwrap_or("")
                .chars()
                .take(128)
                .collect();
            let user_name: String = req
                .user_name
                .as_deref()
                .unwrap_or("")
                .chars()
                .take(256)
                .collect();
            let user_display_name: String = req
                .user_display_name
                .as_deref()
                .unwrap_or(&user_name)
                .chars()
                .take(256)
                .collect();
            let exclude: Vec<String> = req
                .exclude_credentials
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .take(64)
                .filter(|c| c.len() <= 256)
                .cloned()
                .collect();

            // pass-nmh cannot run native Touch ID, so UV is honestly set to false.
            match h.create_passkey(
                rp_id,
                rp_name,
                user_id,
                user_name,
                user_display_name,
                exclude,
                false,
            ) {
                Ok(creation) => {
                    s.touch();
                    ok_resp(id, serde_json::to_value(creation).unwrap_or(Value::Null))
                }
                Err(PassError::Locked) => {
                    s.lock();
                    err_resp(id, "Vault is locked")
                }
                Err(PassError::AlreadyExists) => {
                    err_resp_code(id, "Credential already registered", "InvalidStateError")
                }
                Err(PassError::Passkey(msg)) => err_resp(id, &msg),
                Err(_) => err_resp(id, "Failed to create passkey"),
            }
        }
        "passkey_sign" => {
            let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            let Some(h) = s.handle.as_ref() else {
                return err_resp(id, "Vault is locked");
            };
            let credential_id = req.credential_id.as_deref().unwrap_or("").to_string();
            let rp_id = req.rp_id.as_deref().unwrap_or("").trim().to_lowercase();
            let client_data_json = req.client_data_json.as_deref().unwrap_or("").to_string();
            if credential_id.len() > 256 || rp_id.len() > 253 || client_data_json.len() > 4096 {
                return err_resp(id, "Invalid passkey_sign parameters");
            }
            if req.user_verification.as_deref() == Some("required") {
                return err_resp_code(id, "User verification required", "UserVerificationRequired");
            }
            match h.sign_passkey(credential_id, rp_id, client_data_json, false) {
                Ok(assertion) => {
                    s.touch();
                    ok_resp(id, serde_json::to_value(assertion).unwrap_or(Value::Null))
                }
                Err(PassError::Locked) => {
                    s.lock();
                    err_resp(id, "Vault is locked")
                }
                Err(PassError::Passkey(msg)) => err_resp(id, &msg),
                Err(PassError::EntryNotFound) => err_resp(id, "Passkey not found"),
                Err(_) => err_resp(id, "Failed to sign passkey"),
            }
        }
        "passkey_delete" => {
            let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            let Some(h) = s.handle.as_ref() else {
                return err_resp(id, "Vault is locked");
            };
            let Some(pk_id) = req.entry_id.as_ref().filter(|v| v.len() <= 64) else {
                return err_resp(id, "Invalid entry_id");
            };
            match h.delete_passkey(pk_id.clone()) {
                Ok(()) => {
                    s.touch();
                    ok_resp(id, serde_json::json!({ "deleted": true }))
                }
                Err(PassError::Locked) => {
                    s.lock();
                    err_resp(id, "Vault is locked")
                }
                Err(PassError::EntryNotFound) => err_resp(id, "Passkey not found"),
                Err(_) => err_resp(id, "Failed to delete passkey"),
            }
        }
        _ => err_resp(id, "Unknown action"),
    }
}

fn normalize_host(raw: &str) -> String {
    let s = raw.trim().to_lowercase();
    let without_scheme = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(&s);
    let authority = without_scheme
        .split(&['/', '?', '#'][..])
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("");
    let host = host.strip_prefix("www.").unwrap_or(host);
    if host == "localhost" || is_valid_dns_host(host) {
        host.to_string()
    } else {
        String::new()
    }
}

fn hosts_match(domain: &str, entry_host: &str) -> bool {
    if domain.is_empty() || entry_host.is_empty() {
        return false;
    }
    if domain == entry_host {
        return true;
    }
    if is_valid_rp_id(entry_host) && domain.ends_with(&format!(".{entry_host}")) {
        return true;
    }
    if is_valid_rp_id(domain) && entry_host.ends_with(&format!(".{domain}")) {
        return true;
    }
    false
}

fn read_message<R: Read>(reader: &mut R) -> Option<Zeroizing<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    if reader.read_exact(&mut len_buf).is_err() {
        return None;
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_INPUT_BYTES {
        return None;
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    if reader.read_exact(&mut buf).is_err() {
        return None;
    }
    Some(buf)
}

fn write_message<W: Write>(writer: &mut W, resp: &Response) -> io::Result<()> {
    let mut payload = Zeroizing::new(
        serde_json::to_vec(resp).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
    );
    if payload.len() > MAX_OUTPUT_BYTES {
        let fallback = err_resp(
            resp.id.clone(),
            "Response exceeds native messaging size limit",
        );
        payload = Zeroizing::new(
            serde_json::to_vec(&fallback)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        );
    }
    let len = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(&payload)?;
    writer.flush()
}

fn ok_resp(id: Option<Value>, data: Value) -> Response {
    Response {
        id,
        ok: true,
        data: Some(data),
        error: None,
        error_code: None,
    }
}

fn err_resp(id: Option<Value>, message: &str) -> Response {
    Response {
        id,
        ok: false,
        data: None,
        error: Some(message.to_string()),
        error_code: None,
    }
}

fn err_resp_code(id: Option<Value>, message: &str, code: &'static str) -> Response {
    Response {
        id,
        ok: false,
        data: None,
        error: Some(message.to_string()),
        error_code: Some(code),
    }
}

#[cfg(target_os = "macos")]
mod macos_clipboard {
    use std::ffi::{c_char, c_void};
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::thread;
    use std::time::Duration;

    type Id = *mut c_void;
    type Sel = *const c_void;
    type Class = *const c_void;

    const PASTEBOARD_CURRENT_HOST_ONLY: usize = 1 << 0;
    static OWNED_CHANGE_COUNT: AtomicI64 = AtomicI64::new(-1);

    #[link(name = "AppKit", kind = "framework")]
    extern "C" {}

    #[link(name = "Foundation", kind = "framework")]
    extern "C" {}

    #[link(name = "objc")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> Class;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    unsafe fn sel(name: &[u8]) -> Sel {
        sel_registerName(name.as_ptr() as *const c_char)
    }

    unsafe fn msg0(obj: Id, s: Sel) -> Id {
        let f: extern "C" fn(Id, Sel) -> Id = std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s)
    }

    unsafe fn msg0_isize(obj: Id, s: Sel) -> isize {
        let f: extern "C" fn(Id, Sel) -> isize = std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s)
    }

    unsafe fn msg1_usize(obj: Id, s: Sel, a: usize) -> isize {
        let f: extern "C" fn(Id, Sel, usize) -> isize =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s, a)
    }

    unsafe fn msg1_id_bool(obj: Id, s: Sel, a: Id) -> bool {
        let f: extern "C" fn(Id, Sel, Id) -> bool =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s, a)
    }

    unsafe fn msg2_id_id_bool(obj: Id, s: Sel, a: Id, b: Id) -> bool {
        let f: extern "C" fn(Id, Sel, Id, Id) -> bool =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s, a, b)
    }

    unsafe fn nsstring(s: &str) -> Id {
        let cls = objc_getClass(c"NSString".as_ptr()) as Id;
        let alloc = msg0(cls, sel(b"alloc\0"));
        let init: extern "C" fn(Id, Sel, *const u8, usize, usize) -> Id =
            std::mem::transmute(objc_msgSend as *const c_void);
        // NSUTF8StringEncoding = 4
        let obj = init(
            alloc,
            sel(b"initWithBytes:length:encoding:\0"),
            s.as_ptr(),
            s.len(),
            4,
        );
        msg0(obj, sel(b"autorelease\0"))
    }

    pub fn copy_secure(
        value: &str,
        sensitive: bool,
        clear_after_secs: u64,
    ) -> Result<(), &'static str> {
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let pb_cls = objc_getClass(c"NSPasteboard".as_ptr()) as Id;
            let pb = msg0(pb_cls, sel(b"generalPasteboard\0"));
            if pb.is_null() {
                objc_autoreleasePoolPop(pool);
                return Err("Failed to access macOS pasteboard");
            }

            if sensitive {
                let _ = msg1_usize(
                    pb,
                    sel(b"prepareForNewContentsWithOptions:\0"),
                    PASTEBOARD_CURRENT_HOST_ONLY,
                );
            } else {
                let _ = msg0_isize(pb, sel(b"clearContents\0"));
            }

            let item_cls = objc_getClass(c"NSPasteboardItem".as_ptr()) as Id;
            let item = msg0(msg0(item_cls, sel(b"alloc\0")), sel(b"init\0"));
            let item = msg0(item, sel(b"autorelease\0"));

            let ns_val = nsstring(value);
            let utf8_type = nsstring("public.utf8-plain-text");
            let _ = msg2_id_id_bool(item, sel(b"setString:forType:\0"), ns_val, utf8_type);

            if sensitive {
                let data_cls = objc_getClass(c"NSData".as_ptr()) as Id;
                let empty_data = msg0(data_cls, sel(b"data\0"));
                for marker in [
                    "org.nspasteboard.TransientType",
                    "org.nspasteboard.ConcealedType",
                    "org.nspasteboard.AutoGeneratedType",
                ] {
                    let t = nsstring(marker);
                    let _ = msg2_id_id_bool(item, sel(b"setData:forType:\0"), empty_data, t);
                }
            }

            let arr_cls = objc_getClass(c"NSArray".as_ptr()) as Id;
            let arr_fn: extern "C" fn(Id, Sel, Id) -> Id =
                std::mem::transmute(objc_msgSend as *const c_void);
            let arr = arr_fn(arr_cls, sel(b"arrayWithObject:\0"), item);
            let ok = msg1_id_bool(pb, sel(b"writeObjects:\0"), arr);
            let change_count = msg0_isize(pb, sel(b"changeCount\0")) as i64;
            objc_autoreleasePoolPop(pool);

            if !ok {
                return Err("Failed to write to macOS pasteboard");
            }

            if sensitive {
                OWNED_CHANGE_COUNT.store(change_count, Ordering::SeqCst);
                if clear_after_secs > 0 {
                    thread::spawn(move || {
                        thread::sleep(Duration::from_secs(clear_after_secs));
                        clear_if_matching(change_count);
                    });
                }
            }
            Ok(())
        }
    }

    pub fn clear_immediately_if_owned() {
        let count = OWNED_CHANGE_COUNT.swap(-1, Ordering::SeqCst);
        if count >= 0 {
            clear_if_matching(count);
        }
    }

    fn clear_if_matching(expected: i64) {
        if expected < 0 {
            return;
        }
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let pb_cls = objc_getClass(c"NSPasteboard".as_ptr()) as Id;
            let pb = msg0(pb_cls, sel(b"generalPasteboard\0"));
            if !pb.is_null() {
                let current = msg0_isize(pb, sel(b"changeCount\0")) as i64;
                if current == expected {
                    let _ = msg0_isize(pb, sel(b"clearContents\0"));
                    let _ = OWNED_CHANGE_COUNT.compare_exchange(
                        expected,
                        -1,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
                }
            }
            objc_autoreleasePoolPop(pool);
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod macos_clipboard {
    pub fn copy_secure(
        _value: &str,
        _sensitive: bool,
        _clear_after_secs: u64,
    ) -> Result<(), &'static str> {
        Err("Native secure clipboard is only supported on macOS")
    }

    pub fn clear_immediately_if_owned() {}
}
