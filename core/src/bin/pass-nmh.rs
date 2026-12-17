use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use pass_core::models::PasswordOptions;
use pass_core::passkey::{is_valid_dns_host, is_valid_rp_for_host, is_valid_rp_id};
use pass_core::{generate_secure_password, generate_totp, vault_exists, PassError, VaultHandle};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

const IDLE_LOCK_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const MAX_INPUT_BYTES: usize = 512 * 1024;
const MAX_OUTPUT_BYTES: usize = 1_000_000;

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

    fn enforce_lock_state(&mut self) {
        let Some(ref h) = self.handle else { return };
        let expired = self.last_active_mono.elapsed() >= IDLE_LOCK_TIMEOUT
            || self
                .last_active_wall
                .elapsed()
                .map(|d| d >= IDLE_LOCK_TIMEOUT)
                .unwrap_or(false);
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
    }
}

fn default_vault_path() -> Result<String, &'static str> {
    if let Ok(custom) = std::env::var("PASS_VAULT_PATH") {
        if !custom.is_empty() {
            return Ok(custom);
        }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    if home.is_empty() {
        return Err("HOME environment variable is not set");
    }
    let mut path = PathBuf::from(home);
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
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(15));
        if let Ok(mut s) = watchdog_session.lock() {
            s.enforce_lock_state();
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

fn handle_request(req: &mut Request, vault_path: &str, session_arc: &Arc<Mutex<Session>>) -> Response {
    let id = sanitize_id(req.id.take());

    {
        let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
        s.enforce_lock_state();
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
            match VaultHandle::open_with_password(vault_path.to_string(), pw) {
                Ok(h) => {
                    let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
                    s.lock();
                    s.handle = Some(h);
                    s.touch();
                    ok_resp(id, serde_json::json!({ "unlocked": true }))
                }
                Err(PassError::NotFound) => err_resp(id, "Vault file not found"),
                Err(_) => err_resp(id, "Invalid master password"),
            }
        }
        "lock" => {
            let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            s.lock();
            ok_resp(id, serde_json::json!({ "unlocked": false }))
        }
        "list" => {
            let mut s = session_arc.lock().unwrap_or_else(|e| e.into_inner());
            let Some(h) = s.handle.as_ref() else {
                return err_resp(id, "Vault is locked");
            };
            let domain = normalize_host(req.domain.as_deref().unwrap_or(""));
            let query: String = req.query.as_deref().unwrap_or("").chars().take(128).collect();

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
            match h.get_entry(entry_id.clone()) {
                Ok(e) => {
                    s.touch();
                    let totp = if e.totp_secret.trim().is_empty() {
                        None
                    } else {
                        generate_totp(e.totp_secret.clone()).ok()
                    };
                    ok_resp(
                        id,
                        serde_json::json!({
                            "id": e.id,
                            "title": e.title,
                            "username": e.username,
                            "password": e.password,
                            "website": e.website,
                            "totp": totp,
                        }),
                    )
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
                return err_resp_code(
                    id,
                    "User verification required",
                    "UserVerificationRequired",
                );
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
                return err_resp_code(
                    id,
                    "User verification required",
                    "UserVerificationRequired",
                );
            }
            let rp_name: String = req.rp_name.as_deref().unwrap_or(&rp_id).chars().take(256).collect();
            let user_id: String = req.user_id.as_deref().unwrap_or("").chars().take(128).collect();
            let user_name: String = req.user_name.as_deref().unwrap_or("").chars().take(256).collect();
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
            match h.create_passkey(rp_id, rp_name, user_id, user_name, user_display_name, exclude, false) {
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
                return err_resp_code(
                    id,
                    "User verification required",
                    "UserVerificationRequired",
                );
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
        let fallback = err_resp(resp.id.clone(), "Response exceeds native messaging size limit");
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
