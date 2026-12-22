use serde::Deserialize;
use std::collections::HashSet;
use zeroize::Zeroize;

use crate::models::{
    normalize_folder_path, PasskeyRecord, VaultEntry, VaultPayload, MAX_EXTRA_WEBSITES,
    MAX_FOLDER_CHARS, MAX_NOTES_CHARS, MAX_PASSWORD_CHARS, MAX_SUBTITLE_CHARS, MAX_TITLE_CHARS,
    MAX_TOTP_CHARS, MAX_USERNAME_CHARS, MAX_WEBSITE_CHARS,
};
use crate::passkey::b64url_decode;

pub const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IMPORT_ITEMS: usize = 10_000;
pub const MAX_CREDENTIALS_PER_ITEM: usize = 32;
const MAX_CSV_COLS: usize = 64;
const MAX_CELL_CHARS: usize = MAX_NOTES_CHARS;

fn sanitize_field(raw: &str, max_chars: usize) -> String {
    raw.chars().filter(|&c| c != '\0').take(max_chars).collect()
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ImportSummary {
    pub imported_entries: u32,
    pub imported_totp: u32,
    pub imported_passkeys: u32,
    pub skipped_duplicates: u32,
}

/// RFC 4180 CSV parser supporting quoted fields, escaped quotes (`""`), CRLF/LF, and multi-line cells.
fn parse_csv_rows(input: &str) -> Result<Vec<Vec<String>>, String> {
    if input.len() > MAX_IMPORT_BYTES {
        return Err("Import file exceeds maximum allowed size (16 MiB)".into());
    }
    let text = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut cell_chars = 0usize;
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    if cell_chars < MAX_CELL_CHARS {
                        cell.push('"');
                        cell_chars += 1;
                    }
                } else {
                    in_quotes = false;
                }
            } else if c != '\0' && cell_chars < MAX_CELL_CHARS {
                cell.push(c);
                cell_chars += 1;
            }
        } else {
            match c {
                '"' if cell.is_empty() => in_quotes = true,
                ',' => {
                    if row.len() >= MAX_CSV_COLS {
                        return Err("CSV row exceeds maximum allowed column count".into());
                    }
                    row.push(std::mem::take(&mut cell));
                    cell_chars = 0;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut cell));
                    cell_chars = 0;
                    if row.iter().any(|s| !s.trim().is_empty()) {
                        if rows.len() > MAX_IMPORT_ITEMS {
                            return Err("CSV import exceeds maximum allowed item count".into());
                        }
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut cell));
                    cell_chars = 0;
                    if row.iter().any(|s| !s.trim().is_empty()) {
                        if rows.len() > MAX_IMPORT_ITEMS {
                            return Err("CSV import exceeds maximum allowed item count".into());
                        }
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => {
                    if c != '\0' && cell_chars < MAX_CELL_CHARS {
                        cell.push(c);
                        cell_chars += 1;
                    }
                }
            }
        }
    }

    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        if row.iter().any(|s| !s.trim().is_empty()) {
            if rows.len() > MAX_IMPORT_ITEMS {
                return Err("CSV import exceeds maximum allowed item count".into());
            }
            rows.push(row);
        }
    }

    Ok(rows)
}

fn clean_host(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host_port = without_scheme.split('/').next().unwrap_or(without_scheme);
    let host = host_port.split(':').next().unwrap_or(host_port);
    host.strip_prefix("www.").unwrap_or(host).to_lowercase()
}

fn dedup_key(website: &str, username: &str, password: &str) -> (String, String, String) {
    (
        clean_host(website),
        username.trim().to_lowercase(),
        password.to_string(),
    )
}

pub fn import_apple_csv_into_payload(
    payload: &mut VaultPayload,
    csv_text: &str,
    target_folder: &str,
    now: i64,
) -> Result<ImportSummary, String> {
    let rows = parse_csv_rows(csv_text)?;
    if rows.is_empty() {
        return Err("CSV file is empty".into());
    }

    let header: Vec<String> = rows[0]
        .iter()
        .map(|h| h.trim().to_lowercase().replace([' ', '_', '-'], ""))
        .collect();

    let find_col = |names: &[&str]| -> Option<usize> {
        header.iter().position(|h| names.iter().any(|n| h == n))
    };

    let idx_title = find_col(&["title", "name"]);
    let idx_url = find_col(&["url", "website", "uri", "loginuri"]);
    let idx_user = find_col(&["username", "loginusername", "user", "login"]);
    let idx_pass = find_col(&["password", "loginpassword", "pass"]);
    let idx_notes = find_col(&["notes", "note"]);
    let idx_otp = find_col(&["otpauth", "totp", "logintotp", "otp", "onetimepassword"]);

    if idx_pass.is_none() && idx_user.is_none() && idx_url.is_none() {
        return Err(
            "Unrecognized CSV header. Expected Apple Passwords columns (Title, URL, Username, Password, Notes, OTPAuth)."
                .into(),
        );
    }

    let mut existing: HashSet<(String, String, String)> = payload
        .entries
        .iter()
        .filter(|e| e.deleted_at.is_none())
        .map(|e| dedup_key(&e.website, &e.username, &e.password))
        .collect();

    let folder_norm = sanitize_field(&normalize_folder_path(target_folder), MAX_FOLDER_CHARS);
    let mut summary = ImportSummary {
        imported_entries: 0,
        imported_totp: 0,
        imported_passkeys: 0,
        skipped_duplicates: 0,
    };

    for row in rows.into_iter().skip(1) {
        let get = |idx: Option<usize>| -> String {
            idx.and_then(|i| row.get(i)).cloned().unwrap_or_default()
        };

        let raw_title = sanitize_field(get(idx_title).trim(), MAX_TITLE_CHARS);
        let website = sanitize_field(get(idx_url).trim(), MAX_WEBSITE_CHARS);
        let username = sanitize_field(get(idx_user).trim(), MAX_USERNAME_CHARS);
        let mut password = sanitize_field(&get(idx_pass), MAX_PASSWORD_CHARS);
        let notes = sanitize_field(get(idx_notes).trim(), MAX_NOTES_CHARS);
        let mut totp_secret = sanitize_field(get(idx_otp).trim(), MAX_TOTP_CHARS);

        if raw_title.is_empty()
            && website.is_empty()
            && username.is_empty()
            && password.is_empty()
            && totp_secret.is_empty()
        {
            continue;
        }

        let key = dedup_key(&website, &username, &password);
        if existing.contains(&key) {
            password.zeroize();
            totp_secret.zeroize();
            summary.skipped_duplicates += 1;
            continue;
        }
        existing.insert(key);

        let title = sanitize_field(
            &if !raw_title.is_empty() {
                raw_title
            } else {
                let host = clean_host(&website);
                if !host.is_empty() {
                    host
                } else if !username.is_empty() {
                    username.clone()
                } else {
                    "Imported Entry".to_string()
                }
            },
            MAX_TITLE_CHARS,
        );

        let subtitle = sanitize_field(
            &if !username.is_empty() {
                username.clone()
            } else {
                clean_host(&website)
            },
            MAX_SUBTITLE_CHARS,
        );

        if !totp_secret.is_empty() {
            summary.imported_totp += 1;
        }

        if !folder_norm.is_empty() {
            payload.ensure_folder_at(&folder_norm, now);
        }

        payload.entries.push(VaultEntry {
            id: uuid::Uuid::new_v4().to_string(),
            title,
            subtitle,
            category: "LOGIN".to_string(),
            folder: folder_norm.clone(),
            username,
            password,
            website,
            extra_websites: Vec::new(),
            totp_secret,
            notes,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            revision: 1,
        });
        summary.imported_entries += 1;
    }

    Ok(summary)
}

// --- FIDO Credential Exchange Format (CXF) JSON importer ---

#[derive(Deserialize)]
struct CxfRoot {
    #[serde(default)]
    accounts: Vec<CxfAccount>,
}

#[derive(Deserialize)]
struct CxfAccount {
    #[serde(default)]
    items: Vec<CxfItem>,
}

#[derive(Deserialize)]
struct CxfItem {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    subtitle: Option<String>,
    #[serde(default)]
    credentials: Vec<serde_json::Value>,
    #[serde(default)]
    scope: Option<CxfScope>,
}

#[derive(Deserialize)]
struct CxfScope {
    #[serde(default)]
    urls: Vec<String>,
}

fn str_field(obj: &serde_json::Value, key: &str) -> String {
    obj.get(key)
        .and_then(|v| {
            v.as_str().map(ToOwned::to_owned).or_else(|| {
                v.get("value")
                    .and_then(|x| x.as_str())
                    .map(ToOwned::to_owned)
            })
        })
        .unwrap_or_default()
}

fn decode_b64url(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim().trim_end_matches('=');
    b64url_decode(trimmed).ok()
}

/// Extracts a 32-byte raw P-256 private scalar from either raw 32 bytes or SEC1/PKCS#8 DER.
fn extract_p256_scalar(bytes: &[u8]) -> Option<Vec<u8>> {
    use p256::elliptic_curve::pkcs8::DecodePrivateKey;
    if bytes.len() == 32 && p256::ecdsa::SigningKey::from_slice(bytes).is_ok() {
        return Some(bytes.to_vec());
    }
    if let Ok(sk) = p256::SecretKey::from_pkcs8_der(bytes) {
        return Some(sk.to_bytes().to_vec());
    }
    if let Ok(sk) = p256::SecretKey::from_sec1_der(bytes) {
        return Some(sk.to_bytes().to_vec());
    }
    None
}

pub fn import_cxf_json_into_payload(
    payload: &mut VaultPayload,
    json_text: &str,
    target_folder: &str,
    now: i64,
) -> Result<ImportSummary, String> {
    if json_text.len() > MAX_IMPORT_BYTES {
        return Err("Import file exceeds maximum allowed size (16 MiB)".into());
    }
    let root: CxfRoot =
        serde_json::from_str(json_text).map_err(|e| format!("Invalid CXF JSON export: {e}"))?;

    let total_items: usize = root.accounts.iter().map(|a| a.items.len()).sum();
    if total_items > MAX_IMPORT_ITEMS {
        return Err("CXF import exceeds maximum allowed item count".into());
    }

    let mut existing_entries: HashSet<(String, String, String)> = payload
        .entries
        .iter()
        .filter(|e| e.deleted_at.is_none())
        .map(|e| dedup_key(&e.website, &e.username, &e.password))
        .collect();

    let mut existing_pks: HashSet<String> = payload
        .passkeys
        .iter()
        .filter(|p| p.deleted_at.is_none())
        .map(|p| p.credential_id.clone())
        .collect();

    let folder_norm = sanitize_field(&normalize_folder_path(target_folder), MAX_FOLDER_CHARS);
    let mut summary = ImportSummary {
        imported_entries: 0,
        imported_totp: 0,
        imported_passkeys: 0,
        skipped_duplicates: 0,
    };

    for account in root.accounts {
        for item in account.items {
            if item.credentials.len() > MAX_CREDENTIALS_PER_ITEM {
                return Err("CXF item exceeds maximum allowed credentials array size".into());
            }
            let item_title = sanitize_field(item.title.unwrap_or_default().trim(), MAX_TITLE_CHARS);
            let item_subtitle =
                sanitize_field(item.subtitle.unwrap_or_default().trim(), MAX_SUBTITLE_CHARS);
            let scope_urls: Vec<String> = item
                .scope
                .as_ref()
                .map(|s| {
                    s.urls
                        .iter()
                        .take(MAX_EXTRA_WEBSITES + 1)
                        .map(|u| sanitize_field(u.trim(), MAX_WEBSITE_CHARS))
                        .filter(|u| !u.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let scope_url = scope_urls.first().cloned().unwrap_or_default();
            let extra_urls: Vec<String> = scope_urls.into_iter().skip(1).collect();

            let mut username = String::new();
            let mut password = String::new();
            let mut totp_secret = String::new();
            let mut notes = String::new();
            let mut has_login = false;

            for cred in &item.credentials {
                let kind = cred.get("type").and_then(|v| v.as_str()).unwrap_or("");
                match kind {
                    "basic-auth" => {
                        // FIDO CXF BasicAuthCredential uses `username`; fall back to `userName` for legacy/non-standard exports.
                        let raw_user = {
                            let v = str_field(cred, "username");
                            if v.is_empty() {
                                str_field(cred, "userName")
                            } else {
                                v
                            }
                        };
                        let u = sanitize_field(raw_user.trim(), MAX_USERNAME_CHARS);
                        let p = sanitize_field(&str_field(cred, "password"), MAX_PASSWORD_CHARS);
                        if !u.is_empty() {
                            username = u;
                        }
                        if !p.is_empty() {
                            password = p;
                        }
                        has_login = true;
                    }
                    "totp" => {
                        let secret =
                            sanitize_field(str_field(cred, "secret").trim(), MAX_TOTP_CHARS);
                        if !secret.is_empty() {
                            totp_secret = secret;
                        }
                    }
                    "note" => {
                        let content = sanitize_field(&str_field(cred, "content"), MAX_NOTES_CHARS);
                        if !content.is_empty() {
                            if !notes.is_empty() {
                                notes.push('\n');
                            }
                            notes.push_str(&content);
                            notes = sanitize_field(&notes, MAX_NOTES_CHARS);
                        }
                    }
                    "passkey" => {
                        let cred_id_str = sanitize_field(
                            str_field(cred, "credentialId").trim().trim_end_matches('='),
                            256,
                        );
                        let rp_id =
                            sanitize_field(str_field(cred, "rpId").trim(), 253).to_lowercase();
                        let user_id_str = sanitize_field(
                            str_field(cred, "userHandle").trim().trim_end_matches('='),
                            256,
                        );
                        let raw_pk_user = {
                            let v = str_field(cred, "userName");
                            if v.is_empty() {
                                str_field(cred, "username")
                            } else {
                                v
                            }
                        };
                        let user_name = sanitize_field(raw_pk_user.trim(), MAX_USERNAME_CHARS);
                        let user_display = sanitize_field(
                            str_field(cred, "userDisplayName").trim(),
                            MAX_USERNAME_CHARS,
                        );
                        let key_str = str_field(cred, "key");

                        if !cred_id_str.is_empty() && decode_b64url(&cred_id_str).is_some() {
                            if let Some(key_bytes) = decode_b64url(&key_str) {
                                if let Some(scalar) = extract_p256_scalar(&key_bytes) {
                                    if !rp_id.is_empty() && !existing_pks.contains(&cred_id_str) {
                                        existing_pks.insert(cred_id_str.clone());
                                        payload.passkeys.push(PasskeyRecord {
                                            id: uuid::Uuid::new_v4().to_string(),
                                            credential_id: cred_id_str,
                                            rp_id: rp_id.clone(),
                                            rp_name: if item_title.is_empty() {
                                                rp_id
                                            } else {
                                                item_title.clone()
                                            },
                                            user_id: user_id_str,
                                            user_name: user_name.clone(),
                                            user_display_name: if user_display.is_empty() {
                                                user_name
                                            } else {
                                                user_display
                                            },
                                            private_key_bytes: scalar,
                                            sign_count: 0,
                                            created_at: now,
                                            updated_at: now,
                                            deleted_at: None,
                                            revision: 1,
                                        });
                                        summary.imported_passkeys += 1;
                                    } else if existing_pks.contains(&cred_id_str) {
                                        summary.skipped_duplicates += 1;
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }

            if has_login || !totp_secret.is_empty() {
                let key = dedup_key(&scope_url, &username, &password);
                if existing_entries.contains(&key) {
                    password.zeroize();
                    totp_secret.zeroize();
                    summary.skipped_duplicates += 1;
                    continue;
                }
                existing_entries.insert(key);
                if !totp_secret.is_empty() {
                    summary.imported_totp += 1;
                }
                if !folder_norm.is_empty() {
                    payload.ensure_folder_at(&folder_norm, now);
                }
                payload.entries.push(VaultEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    title: if !item_title.is_empty() {
                        item_title
                    } else {
                        clean_host(&scope_url)
                    },
                    subtitle: if !item_subtitle.is_empty() {
                        item_subtitle
                    } else {
                        username.clone()
                    },
                    category: "LOGIN".to_string(),
                    folder: folder_norm.clone(),
                    username,
                    password,
                    website: scope_url,
                    extra_websites: extra_urls,
                    totp_secret,
                    notes,
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                    revision: 1,
                });
                summary.imported_entries += 1;
            }
        }
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_csv_parses_quotes_multiline_totp_and_deduplicates() {
        let csv = "\u{feff}Title,URL,Username,Password,Notes,OTPAuth\r\n\
GitHub,https://github.com/login,mxwq,\"P@ss,with\"\"quotes\",\"Line 1\nLine 2\",otpauth://totp/GitHub:mxwq?secret=JBSWY3DPEHPK3PXP\r\n\
GitHub Dup,https://www.github.com/settings,mxwq,\"P@ss,with\"\"quotes\",,\r\n\
Stripe,https://stripe.com,admin@co.io,Strong#99!,,\r\n";

        let mut payload = VaultPayload::new();
        let res =
            import_apple_csv_into_payload(&mut payload, csv, "Apple Import", 1700000000).unwrap();

        assert_eq!(res.imported_entries, 2);
        assert_eq!(res.imported_totp, 1);
        assert_eq!(res.skipped_duplicates, 1);
        assert_eq!(payload.entries.len(), 2);
        assert_eq!(payload.entries[0].password, "P@ss,with\"quotes");
        assert_eq!(payload.entries[0].notes, "Line 1\nLine 2");
        assert!(payload.entries[0].totp_secret.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(payload.entries[0].folder, "Apple Import");
    }

    #[test]
    fn cxf_json_imports_login_totp_and_p256_passkey() {
        use p256::elliptic_curve::pkcs8::EncodePrivateKey;
        use rand_core::OsRng;

        let sk = p256::SecretKey::random(&mut OsRng);
        let pkcs8 = sk.to_pkcs8_der().unwrap();
        let key_b64 = crate::passkey::b64url_encode(pkcs8.as_bytes());
        let cid_b64 = crate::passkey::b64url_encode(b"test-cred-id-123");
        let uid_b64 = crate::passkey::b64url_encode(b"user-handle-1");

        let json = format!(
            r#"{{
              "accounts": [{{
                "items": [{{
                  "title": "GitHub",
                  "scope": {{ "urls": ["https://github.com"] }},
                  "credentials": [
                    {{ "type": "basic-auth", "username": {{ "value": "mxwq" }}, "password": {{ "value": "Secr3t!Pass" }} }},
                    {{ "type": "totp", "secret": "JBSWY3DPEHPK3PXP" }},
                    {{
                      "type": "passkey",
                      "credentialId": "{cid_b64}",
                      "rpId": "github.com",
                      "userHandle": "{uid_b64}",
                      "userName": "mxwq",
                      "userDisplayName": "Max",
                      "key": "{key_b64}"
                    }}
                  ]
                }}]
              }}]
            }}"#
        );

        let mut payload = VaultPayload::new();
        let res =
            import_cxf_json_into_payload(&mut payload, &json, "Imported", 1700000000).unwrap();
        assert_eq!(res.imported_entries, 1);
        assert_eq!(res.imported_totp, 1);
        assert_eq!(res.imported_passkeys, 1);
        assert_eq!(payload.entries[0].username, "mxwq");
        assert_eq!(payload.entries[0].password, "Secr3t!Pass");
        assert_eq!(payload.passkeys.len(), 1);
        assert_eq!(payload.passkeys[0].rp_id, "github.com");
    }

    #[test]
    fn import_enforces_size_and_credential_array_limits() {
        let mut payload = VaultPayload::new();
        let huge_csv = "a".repeat(MAX_IMPORT_BYTES + 1);
        assert!(import_apple_csv_into_payload(&mut payload, &huge_csv, "", 1700000000).is_err());

        let many_creds: Vec<String> = (0..=MAX_CREDENTIALS_PER_ITEM)
            .map(|_| r#"{"type":"note","content":"x"}"#.to_string())
            .collect();
        let bad_cxf = format!(
            r#"{{"accounts":[{{"items":[{{"title":"Big","credentials":[{}]}}]}}]}}"#,
            many_creds.join(",")
        );
        assert!(import_cxf_json_into_payload(&mut payload, &bad_cxf, "", 1700000000).is_err());
    }
}
