use std::net::IpAddr;

use p256::ecdsa::{signature::Signer, DerSignature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::models::{PasskeyAssertion, PasskeyCreation, PasskeyRecord};

// WebAuthn flags for single-device local credentials (BE=0, BS=0):
// UP (0x01) | AT (0x40) for attestation, UP (0x01) for assertion; UV (0x04) set ONLY when genuinely verified.
const FLAGS_ATTESTATION_BASE: u8 = 0x41;
const FLAGS_ASSERTION_BASE: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const MAX_CLIENT_DATA_BYTES: usize = 4096;

pub fn create_passkey(
    rp_id: &str,
    rp_name: &str,
    user_id_b64url: &str,
    user_name: &str,
    user_display_name: &str,
    user_verified: bool,
    now_unix: i64,
) -> Result<(PasskeyRecord, PasskeyCreation), String> {
    let rp_id = rp_id.trim().to_lowercase();
    if !is_valid_rp_id(&rp_id) {
        return Err("Invalid rp_id".into());
    }
    let decoded_uid = b64url_decode(user_id_b64url)?;
    if decoded_uid.is_empty() || decoded_uid.len() > 64 {
        return Err("user_id must be 1..=64 bytes".into());
    }

    let mut cred_id_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut cred_id_bytes);
    let credential_id = b64url_encode(&cred_id_bytes);

    let signing_key = SigningKey::random(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let raw_key = Zeroizing::new(signing_key.to_bytes());
    let private_key_bytes = raw_key.to_vec();

    let encoded_point = verifying_key.to_encoded_point(false);
    let x = encoded_point.x().ok_or("Missing P-256 X coordinate")?;
    let y = encoded_point.y().ok_or("Missing P-256 Y coordinate")?;

    let spki_der = verifying_key
        .to_public_key_der()
        .map_err(|e| format!("Failed to encode SPKI: {e}"))?;

    let cose_key = encode_cose_es256_public_key(x.as_slice(), y.as_slice());

    let flags = FLAGS_ATTESTATION_BASE | if user_verified { FLAG_UV } else { 0 };
    let rp_id_hash = Sha256::digest(rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(37 + 16 + 2 + cred_id_bytes.len() + cose_key.len());
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&(cred_id_bytes.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id_bytes);
    auth_data.extend_from_slice(&cose_key);

    let attestation_object = encode_none_attestation_object(&auth_data);

    let record = PasskeyRecord {
        id: uuid::Uuid::new_v4().to_string(),
        credential_id: credential_id.clone(),
        rp_id: rp_id.clone(),
        rp_name: if rp_name.trim().is_empty() {
            rp_id
        } else {
            rp_name.trim().chars().take(256).collect()
        },
        user_id: user_id_b64url.to_string(),
        user_name: user_name.chars().take(256).collect(),
        user_display_name: user_display_name.chars().take(256).collect(),
        private_key_bytes,
        sign_count: 0,
        created_at: now_unix,
        updated_at: now_unix,
        deleted_at: None,
        revision: 1,
    };

    let creation = PasskeyCreation {
        credential_id,
        attestation_object_b64url: b64url_encode(&attestation_object),
        authenticator_data_b64url: b64url_encode(&auth_data),
        public_key_spki_b64url: b64url_encode(spki_der.as_bytes()),
    };

    Ok((record, creation))
}

pub fn sign_assertion(
    record: &PasskeyRecord,
    sign_count: u32,
    client_data_json_b64url: &str,
    user_verified: bool,
) -> Result<PasskeyAssertion, String> {
    sign_assertion_with_origin(
        record,
        sign_count,
        client_data_json_b64url,
        user_verified,
        None,
    )
}

pub(crate) fn sign_assertion_with_origin(
    record: &PasskeyRecord,
    sign_count: u32,
    client_data_json_b64url: &str,
    user_verified: bool,
    android_origin: Option<&str>,
) -> Result<PasskeyAssertion, String> {
    if android_origin.is_some() && !user_verified {
        return Err("Android passkeys require user verification".into());
    }
    let client_data_json = b64url_decode(client_data_json_b64url)?;
    validate_client_data_for_rp(&client_data_json, &record.rp_id, android_origin)?;
    let client_data_hash: [u8; 32] = Sha256::digest(&client_data_json).into();
    sign_assertion_hash(record, sign_count, &client_data_hash, user_verified)
}

pub(crate) fn sign_assertion_with_hash(
    record: &PasskeyRecord,
    sign_count: u32,
    client_data_hash: &[u8],
    user_verified: bool,
) -> Result<PasskeyAssertion, String> {
    if !user_verified {
        return Err("Pre-hashed passkey assertions require user verification".into());
    }
    let hash: &[u8; 32] = client_data_hash
        .try_into()
        .map_err(|_| "client_data_hash must be 32 bytes".to_string())?;
    sign_assertion_hash(record, sign_count, hash, user_verified)
}

fn sign_assertion_hash(
    record: &PasskeyRecord,
    sign_count: u32,
    client_data_hash: &[u8; 32],
    user_verified: bool,
) -> Result<PasskeyAssertion, String> {
    let signing_key = SigningKey::from_slice(&record.private_key_bytes)
        .map_err(|e| format!("Invalid P-256 private key: {e}"))?;

    let flags = FLAGS_ASSERTION_BASE | if user_verified { FLAG_UV } else { 0 };
    let rp_id_hash = Sha256::digest(record.rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(client_data_hash);

    let signature: DerSignature = signing_key.sign(&signed_payload);

    Ok(PasskeyAssertion {
        credential_id: record.credential_id.clone(),
        authenticator_data_b64url: b64url_encode(&auth_data),
        signature_b64url: b64url_encode(signature.as_bytes()),
        user_handle_b64url: record.user_id.clone(),
    })
}

fn validate_client_data_for_rp(
    client_data_json: &[u8],
    rp_id: &str,
    android_origin: Option<&str>,
) -> Result<(), String> {
    if client_data_json.is_empty() || client_data_json.len() > MAX_CLIENT_DATA_BYTES {
        return Err("clientDataJSON exceeds allowed size".into());
    }
    let val: serde_json::Value = serde_json::from_slice(client_data_json)
        .map_err(|_| "Malformed clientDataJSON".to_string())?;
    let obj = val
        .as_object()
        .ok_or_else(|| "clientDataJSON must be a JSON object".to_string())?;
    if obj.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
        return Err("clientDataJSON type must be webauthn.get".into());
    }
    let challenge = obj.get("challenge").and_then(|v| v.as_str()).unwrap_or("");
    if challenge.is_empty()
        || challenge.len() > 256
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || b64url_decode(challenge)
            .map(|d| d.is_empty())
            .unwrap_or(true)
    {
        return Err("Missing or invalid challenge in clientDataJSON".into());
    }
    if let Some(cross_origin) = obj.get("crossOrigin") {
        if cross_origin.as_bool() != Some(false) {
            return Err("Cross-origin WebAuthn assertions are not supported".into());
        }
    }
    let origin = obj
        .get("origin")
        .and_then(|v| v.as_str())
        .ok_or("Missing origin in clientDataJSON")?;
    if let Some(expected) = android_origin {
        let hash = origin
            .strip_prefix("android:apk-key-hash:")
            .filter(|hash| hash.len() == 43 && origin == expected)
            .ok_or("Invalid Android origin")?;
        let digest = b64url_decode(hash)?;
        if digest.len() != 32 || b64url_encode(&digest) != hash {
            return Err("Invalid Android certificate hash".into());
        }
        return Ok(());
    }
    let host = extract_origin_host(origin)?;
    if !is_valid_rp_for_host(rp_id, &host) {
        return Err(format!(
            "Origin host '{host}' is not allowed for rp_id '{rp_id}'"
        ));
    }
    Ok(())
}

pub fn is_valid_dns_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    true
}

/// Validates rpId using the full Mozilla Public Suffix List (including private suffixes like
/// blogspot.com, myshopify.com, github.io, s3.amazonaws.com, etc.).
pub fn is_valid_rp_id(rp_id: &str) -> bool {
    let rp = rp_id.trim().to_lowercase();
    if rp == "localhost" {
        return true;
    }
    if !is_valid_dns_host(&rp) || !rp.contains('.') {
        return false;
    }
    psl::domain(rp.as_bytes()).is_some()
}

pub fn is_valid_rp_for_host(rp_id: &str, host: &str) -> bool {
    let rp = rp_id.trim().to_lowercase();
    let host = host.trim().to_lowercase();
    if !is_valid_rp_id(&rp) {
        return false;
    }
    if rp == "localhost" {
        return host == "localhost";
    }
    if !is_valid_dns_host(&host) {
        return false;
    }
    host == rp || host.ends_with(&format!(".{rp}"))
}

fn extract_origin_host(origin: &str) -> Result<String, String> {
    if origin.is_empty() || origin.len() > 300 || !origin.is_ascii() {
        return Err("Origin must be a valid ASCII serialized origin".into());
    }
    if origin
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'?' | b'#' | b'@' | b'\\' | b'[' | b']'))
    {
        return Err("Invalid character in origin".into());
    }

    let (is_http, authority) = if let Some(rest) = origin.strip_prefix("https://") {
        (false, rest)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        (true, rest)
    } else {
        return Err("Origin must use lowercase https:// (or http://localhost)".into());
    };

    if authority.contains('/') || authority.is_empty() {
        return Err("Origin must not contain a path".into());
    }

    let (host_raw, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host_raw.is_empty() {
        return Err("Missing hostname in origin".into());
    }

    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.starts_with('0')
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("Invalid port syntax in origin".into());
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| "Invalid port range in origin".to_string())?;
        if port == 0 {
            return Err("Invalid port 0 in origin".into());
        }
    }

    // Browser serialized origins always use lowercase ASCII (Punycode for IDN).
    if host_raw.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("Origin hostname must be canonical lowercase ASCII".into());
    }

    if is_http {
        if host_raw != "localhost" {
            return Err("Plaintext http:// origin is only allowed for exact localhost".into());
        }
        return Ok(host_raw.to_string());
    }

    if host_raw == "localhost" || is_valid_dns_host(host_raw) {
        Ok(host_raw.to_string())
    } else {
        Err("Invalid origin hostname".into())
    }
}

fn encode_cose_es256_public_key(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(77);
    out.push(0xA5);
    out.push(0x01);
    out.push(0x02);
    out.push(0x03);
    out.push(0x26);
    out.push(0x20);
    out.push(0x01);
    out.push(0x21);
    cbor_write_bytes(&mut out, x);
    out.push(0x22);
    cbor_write_bytes(&mut out, y);
    out
}

fn encode_none_attestation_object(auth_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(auth_data.len() + 40);
    out.push(0xA3);
    cbor_write_text(&mut out, "fmt");
    cbor_write_text(&mut out, "none");
    cbor_write_text(&mut out, "attStmt");
    out.push(0xA0);
    cbor_write_text(&mut out, "authData");
    cbor_write_bytes(&mut out, auth_data);
    out
}

fn cbor_write_type_and_len(out: &mut Vec<u8>, major: u8, len: usize) {
    let prefix = major << 5;
    if len < 24 {
        out.push(prefix | (len as u8));
    } else if len <= 0xFF {
        out.push(prefix | 24);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(prefix | 25);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(prefix | 26);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

fn cbor_write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_write_type_and_len(out, 2, bytes.len());
    out.extend_from_slice(bytes);
}

fn cbor_write_text(out: &mut Vec<u8>, text: &str) {
    cbor_write_type_and_len(out, 3, text.len());
    out.extend_from_slice(text.as_bytes());
}

pub fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let cap = input.len().saturating_add(2) / 3 * 4;
    let mut out = String::with_capacity(cap);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        }
        i += 3;
    }
    out
}

pub fn b64url_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::with_capacity(input.len());
    let mut saw_pad = false;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return Err("Invalid padding in base64url".into());
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err("Invalid base64url character".into()),
        };
        vals.push(v);
    }

    let rem = vals.len() % 4;
    if rem == 1 {
        return Err("Invalid base64url length".into());
    }
    if rem == 2 && (vals[vals.len() - 1] & 0x0F) != 0 {
        return Err("Non-canonical trailing bits in base64url".into());
    }
    if rem == 3 && (vals[vals.len() - 1] & 0x03) != 0 {
        return Err("Non-canonical trailing bits in base64url".into());
    }

    let cap = (vals.len() / 4) * 3 + if rem > 0 { rem - 1 } else { 0 };
    let mut out = Vec::with_capacity(cap);
    let mut i = 0;
    while i + 1 < vals.len() {
        let v0 = vals[i] as u32;
        let v1 = vals[i + 1] as u32;
        out.push(((v0 << 2) | (v1 >> 4)) as u8);
        if i + 2 < vals.len() {
            let v2 = vals[i + 2] as u32;
            out.push((((v1 & 0x0F) << 4) | (v2 >> 2)) as u8);
            if i + 3 < vals.len() {
                let v3 = vals[i + 3] as u32;
                out.push((((v2 & 0x03) << 6) | v3) as u8);
            }
        }
        i += 4;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Verifier, VerifyingKey};

    #[test]
    fn passkey_psl_uv_and_origin_validation() {
        let (record, creation) = create_passkey(
            "github.com",
            "GitHub",
            &b64url_encode(b"user-42"),
            "mxwq",
            "Max",
            false,
            1700000000,
        )
        .unwrap();

        let att_auth_data = b64url_decode(&creation.authenticator_data_b64url).unwrap();
        assert_eq!(att_auth_data[32], 0x41); // UP|AT, BE=0, BS=0, UV=0

        let client_data = br#"{"type":"webauthn.get","challenge":"YWJjMTIz","origin":"https://github.com","crossOrigin":false}"#;
        let assertion_no_uv =
            sign_assertion(&record, 1, &b64url_encode(client_data), false).unwrap();
        let auth_no_uv = b64url_decode(&assertion_no_uv.authenticator_data_b64url).unwrap();
        assert_eq!(auth_no_uv[32], 0x01); // UP only, BE=0, BS=0, UV=0
        assert_eq!(
            u32::from_be_bytes(auth_no_uv[33..37].try_into().unwrap()),
            1
        );

        let assertion_uv = sign_assertion(&record, 2, &b64url_encode(client_data), true).unwrap();
        let auth_uv = b64url_decode(&assertion_uv.authenticator_data_b64url).unwrap();
        assert_eq!(auth_uv[32], 0x05); // UP|UV, BE=0, BS=0
        assert_eq!(u32::from_be_bytes(auth_uv[33..37].try_into().unwrap()), 2);

        // Verify signature
        let signing_key = SigningKey::from_slice(&record.private_key_bytes).unwrap();
        let verifying_key = VerifyingKey::from(&signing_key);
        let sig_bytes = b64url_decode(&assertion_uv.signature_b64url).unwrap();
        let der_sig = DerSignature::from_bytes(&sig_bytes).unwrap();
        let mut signed_payload = auth_uv;
        signed_payload.extend_from_slice(&Sha256::digest(client_data));
        verifying_key.verify(&signed_payload, &der_sig).unwrap();

        // Pre-hashed assertion signing (privileged browser clientDataHash)
        let hash_bytes: [u8; 32] = Sha256::digest(client_data).into();
        let assertion_hash = sign_assertion_with_hash(&record, 3, &hash_bytes, true).unwrap();
        let auth_hash = b64url_decode(&assertion_hash.authenticator_data_b64url).unwrap();
        assert_eq!(auth_hash[32], 0x05);
        assert_eq!(u32::from_be_bytes(auth_hash[33..37].try_into().unwrap()), 3);
        let sig_hash =
            DerSignature::from_bytes(&b64url_decode(&assertion_hash.signature_b64url).unwrap())
                .unwrap();
        let mut payload_hash = auth_hash;
        payload_hash.extend_from_slice(&hash_bytes);
        verifying_key.verify(&payload_hash, &sig_hash).unwrap();
        assert!(sign_assertion_with_hash(&record, 4, &hash_bytes, false).is_err());
        assert!(sign_assertion_with_hash(&record, 4, &[0u8; 31], true).is_err());

        // Full Mozilla PSL rejects blogspot.com, myshopify.com, github.io, co.uk, com, IP literals
        for bad_rp in [
            "com",
            "com.",
            "co.uk",
            "github.io",
            "blogspot.com",
            "myshopify.com",
            "127.0.0.1",
        ] {
            assert!(
                !is_valid_rp_id(bad_rp),
                "Expected PSL rejection for {bad_rp}"
            );
        }
        assert!(is_valid_rp_for_host(
            "myblog.blogspot.com",
            "myblog.blogspot.com"
        ));
        assert!(!is_valid_rp_for_host("blogspot.com", "evil.blogspot.com"));
        assert!(is_valid_rp_for_host("github.com", "gist.github.com"));
        assert!(is_valid_rp_for_host("localhost", "localhost"));

        // Crafted origins must fail (S9)
        for bad_origin in [
            "https://evil.com",
            "https://evil.com?.github.com",
            "https://github.com:443@evil.com",
            "http://localhost.github.com",
            "https://github.com/login",
            "https://github.com:0",
            "https://github.com:+443",
            "https://github.com:0443",
            "https://github.com:99999",
            "https://GITHUB.COM",
            "HTTPS://github.com",
            "https://gіthub.com", // Cyrillic homoglyph
        ] {
            let payload = format!(
                r#"{{"type":"webauthn.get","challenge":"YWJjMTIz","origin":"{bad_origin}"}}"#
            );
            assert!(
                sign_assertion(&record, 1, &b64url_encode(payload.as_bytes()), false).is_err(),
                "Expected rejection for origin {bad_origin}"
            );
        }

        // Valid port & localhost port accepted
        let with_port = br#"{"type":"webauthn.get","challenge":"YWJjMTIz","origin":"https://github.com:8443","crossOrigin":false}"#;
        assert!(sign_assertion(&record, 1, &b64url_encode(with_port), false).is_ok());

        // Malformed clientDataJSON / non-boolean crossOrigin / invalid challenge rejected
        for bad_cd in [
            "[]",
            r#"{"type":"webauthn.get","challenge":"YWJjMTIz","origin":"https://github.com","crossOrigin":"false"}"#,
            r#"{"type":"webauthn.get","challenge":"abc123","origin":"https://github.com"}"#,
            r#"{"type":"webauthn.create","challenge":"YWJjMTIz","origin":"https://github.com"}"#,
        ] {
            assert!(
                sign_assertion(&record, 1, &b64url_encode(bad_cd.as_bytes()), false).is_err(),
                "Expected rejection for clientDataJSON {bad_cd}"
            );
        }
    }
}
