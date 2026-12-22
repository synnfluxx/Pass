use std::io::{Read, Write};
use std::process::{Command, Stdio};

use p256::ecdsa::{signature::Verifier, DerSignature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use pass_core::passkey::{b64url_decode, b64url_encode};
use pass_core::VaultHandle;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

fn nmh_call(stdin: &mut impl Write, stdout: &mut impl Read, payload: Value) -> Value {
    let raw = serde_json::to_vec(&payload).unwrap();
    stdin.write_all(&(raw.len() as u32).to_le_bytes()).unwrap();
    stdin.write_all(&raw).unwrap();
    stdin.flush().unwrap();

    let mut len_buf = [0u8; 4];
    stdout.read_exact(&mut len_buf).unwrap();
    let len = u32::from_le_bytes(len_buf) as usize;
    let mut resp_buf = vec![0u8; len];
    stdout.read_exact(&mut resp_buf).unwrap();
    serde_json::from_slice(&resp_buf).unwrap()
}

#[test]
fn e2e_extension_autofill_2fa_and_passkey_flow() {
    // PASS_VAULT_PATH is intentionally disabled in release builds so a release binary cannot be redirected
    // away from the canonical vault. Skip this isolated E2E test under `--release` instead of touching
    // the user's real vault.
    if !cfg!(debug_assertions) {
        return;
    }

    let dir = tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let vault_path = dir.path().join("demo.passvault");
    let vault_str = vault_path.to_string_lossy().to_string();

    // 1. Seed a real encrypted vault (simulating Pass.app)
    let app = VaultHandle::create(vault_str.clone(), "correct-horse-battery-99!".into()).unwrap();
    app.seed_sample_entries().unwrap();
    app.lock();

    // 2. Spawn the real pass-nmh binary (simulating browser Native Messaging)
    let bin = env!("CARGO_BIN_EXE_pass-nmh");
    let mut child = Command::new(bin)
        .env("PASS_VAULT_PATH", &vault_str)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to spawn pass-nmh");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();

    // Step 1: Status (locked)
    let r = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({ "id": 1, "action": "status" }),
    );
    println!("[1] status (locked):       {r}");
    assert_eq!(r["ok"], true);
    assert_eq!(r["data"]["unlocked"], false);

    // Step 2: Wrong master password rejected
    let r = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({ "id": 2, "action": "unlock", "master_password": "wrong-password" }),
    );
    println!("[2] unlock (wrong pw):     {r}");
    assert_eq!(r["ok"], false);

    // Step 3: Unlock with master password
    let r = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({ "id": 3, "action": "unlock", "master_password": "correct-horse-battery-99!" }),
    );
    println!("[3] unlock (correct pw):   {r}");
    assert_eq!(r["ok"], true);

    // Step 4: Extension popup lists entries for active tab domain "github.com"
    let r = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({ "id": 4, "action": "list", "domain": "github.com", "query": "" }),
    );
    let entries = r["data"]["entries"].as_array().unwrap();
    let gh = &entries[0];
    println!(
        "[4] match github.com:      title={} user={} matched={} has_totp={}",
        gh["title"], gh["username"], gh["matched"], gh["has_totp"]
    );
    assert_eq!(gh["title"], "GitHub");
    assert_eq!(gh["matched"], true);
    assert_eq!(gh["has_totp"], true);
    assert!(gh.get("password").is_none());
    assert!(gh.get("totp_secret").is_none());
    assert!(gh.get("notes").is_none());

    // Step 5: Extension clicks "Fill" -> fetches credentials + live 2FA TOTP code
    let gh_id = gh["id"].as_str().unwrap().to_string();
    let r = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({ "id": 5, "action": "get", "entry_id": gh_id }),
    );
    let totp_code = r["data"]["totp"]["code"].as_str().unwrap();
    let rem = r["data"]["totp"]["remaining_seconds"].as_u64().unwrap();
    println!(
        "[5] fill + 2FA TOTP:       user={} pass_len={} totp={} ({}s left)",
        r["data"]["username"],
        r["data"]["password"].as_str().unwrap().len(),
        totp_code,
        rem
    );
    assert_eq!(totp_code.len(), 6);

    // Step 6: Website calls navigator.credentials.create() -> Passkey registration
    let r = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({
            "id": 6,
            "action": "passkey_create",
            "rp_id": "github.com",
            "rp_name": "GitHub",
            "user_id": b64url_encode(b"uid-9001"),
            "user_name": "mxwq",
            "user_display_name": "Max"
        }),
    );
    assert_eq!(r["ok"], true);
    let cred_id = r["data"]["credential_id"].as_str().unwrap().to_string();
    let spki_b64 = r["data"]["public_key_spki_b64url"]
        .as_str()
        .unwrap()
        .to_string();
    println!(
        "[6] passkey_create:        cred_id={}... spki_bytes={}",
        &cred_id[..12],
        b64url_decode(&spki_b64).unwrap().len()
    );

    // Step 7: Exact rpId lookup + PSL rejection for blogspot.com + excludeCredentials check
    let exact = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({ "id": 7, "action": "passkey_find", "rp_id": "github.com", "allow_credentials": [] }),
    );
    let psl_bad = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({ "id": 71, "action": "passkey_find", "rp_id": "blogspot.com", "origin_host": "evil.blogspot.com", "allow_credentials": [] }),
    );
    let evil = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({ "id": 8, "action": "passkey_find", "rp_id": "evil.com", "allow_credentials": [] }),
    );
    let dup = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({
            "id": 81,
            "action": "passkey_create",
            "rp_id": "github.com",
            "rp_name": "GitHub",
            "user_id": b64url_encode(b"uid-9001"),
            "user_name": "mxwq",
            "exclude_credentials": [cred_id]
        }),
    );
    println!(
        "[7] passkey_find & PSL:    github.com={} evil.com={} blogspot_ok={} dup_code={}",
        exact["data"]["passkeys"].as_array().unwrap().len(),
        evil["data"]["passkeys"].as_array().unwrap().len(),
        psl_bad["ok"],
        dup["error_code"]
    );
    assert_eq!(exact["data"]["passkeys"].as_array().unwrap().len(), 1);
    assert_eq!(evil["data"]["passkeys"].as_array().unwrap().len(), 0);
    assert_eq!(psl_bad["ok"], false);
    assert_eq!(dup["error_code"], "InvalidStateError");

    // Step 8: Website calls navigator.credentials.get() -> Passkey sign + server-side ECDSA verify
    let challenge_json = br#"{"type":"webauthn.get","challenge":"cmFuZG9tLXNlcnZlci1jaGFsbGVuZ2UtMTIz","origin":"https://github.com","crossOrigin":false}"#;
    let r = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({
            "id": 9,
            "action": "passkey_sign",
            "credential_id": cred_id,
            "rp_id": "github.com",
            "client_data_json": b64url_encode(challenge_json)
        }),
    );
    assert_eq!(r["ok"], true);
    let auth_data =
        b64url_decode(r["data"]["authenticator_data_b64url"].as_str().unwrap()).unwrap();
    let sig_bytes = b64url_decode(r["data"]["signature_b64url"].as_str().unwrap()).unwrap();

    // Simulate website backend verifying the signature using ONLY the public key from step 6
    let spki_der = b64url_decode(&spki_b64).unwrap();
    let server_pub = VerifyingKey::from_public_key_der(&spki_der).unwrap();
    let der_sig = DerSignature::from_bytes(&sig_bytes).unwrap();
    let mut signed_msg = auth_data.clone();
    signed_msg.extend_from_slice(&Sha256::digest(challenge_json));
    server_pub
        .verify(&signed_msg, &der_sig)
        .expect("WebAuthn signature verification failed");
    let sign_count = u32::from_be_bytes(auth_data[33..37].try_into().unwrap());
    println!(
        "[8] passkey_sign + verify: ECDSA P-256 VALID! flags=0x{:02x} sign_count={}",
        auth_data[32], sign_count
    );
    assert_eq!(auth_data[32], 0x01); // UP only, BE=0, BS=0, UV=0
    assert_eq!(sign_count, 1);

    // Second assertion must increment sign_count monotonically to 2
    let r2 = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({
            "id": 90,
            "action": "passkey_sign",
            "credential_id": cred_id,
            "rp_id": "github.com",
            "client_data_json": b64url_encode(challenge_json)
        }),
    );
    assert_eq!(r2["ok"], true);
    let auth_data2 =
        b64url_decode(r2["data"]["authenticator_data_b64url"].as_str().unwrap()).unwrap();
    assert_eq!(
        u32::from_be_bytes(auth_data2[33..37].try_into().unwrap()),
        2
    );

    // Step 8b: userVerification=required must not fake UV=1
    let uv_req = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({
            "id": 91,
            "action": "passkey_sign",
            "credential_id": cred_id,
            "rp_id": "github.com",
            "user_verification": "required",
            "client_data_json": b64url_encode(challenge_json)
        }),
    );
    assert_eq!(uv_req["ok"], false);
    assert_eq!(uv_req["error_code"], "UserVerificationRequired");

    // Step 9: Phishing attempt with origin=https://evil.com must be rejected
    let phishing_json = br#"{"type":"webauthn.get","challenge":"ZXZpbC1jaGFsbGVuZ2U","origin":"https://evil.com","crossOrigin":false}"#;
    let r = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({
            "id": 10,
            "action": "passkey_sign",
            "credential_id": cred_id,
            "rp_id": "github.com",
            "client_data_json": b64url_encode(phishing_json)
        }),
    );
    println!(
        "[9] phishing origin test:  ok={} error={}",
        r["ok"], r["error"]
    );
    assert_eq!(r["ok"], false);

    // Step 10: Global lock epoch sync from Pass.app locks pass-nmh immediately
    let app2 =
        VaultHandle::open_with_password(vault_str.clone(), "correct-horse-battery-99!".into())
            .unwrap();
    app2.lock_all_sessions().unwrap();
    let r = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({ "id": 12, "action": "get", "entry_id": gh_id }),
    );
    println!(
        "[10] get after app lock:   ok={} error={}",
        r["ok"], r["error"]
    );
    assert_eq!(r["ok"], false);

    // Step 11: Re-unlock in pass-nmh, then lock from browser -> locks Pass.app globally too (S6)
    let r = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({ "id": 13, "action": "unlock", "master_password": "correct-horse-battery-99!" }),
    );
    assert_eq!(r["ok"], true);
    let app3 =
        VaultHandle::open_with_password(vault_str.clone(), "correct-horse-battery-99!".into())
            .unwrap();
    assert!(app3.is_unlocked());
    let r = nmh_call(
        &mut stdin,
        &mut stdout,
        json!({ "id": 14, "action": "lock" }),
    );
    assert_eq!(r["ok"], true);
    assert!(!app3.is_unlocked());

    drop(stdin);
    let _ = child.wait();
}
