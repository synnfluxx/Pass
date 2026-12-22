use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use pass_core::models::EntryDraft;
use pass_core::{PassError, VaultHandle};
use tempfile::tempdir;

const PW_1: &str = "correct-horse-battery-99!";
const PW_2: &str = "galaxy-timber-anchor-77#";

struct LiveSyncServer {
    bin_path: PathBuf,
    db_path: PathBuf,
    addr: String,
    child: Child,
}

impl Drop for LiveSyncServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl LiveSyncServer {
    fn start(work_dir: &Path) -> Self {
        let server_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("server");
        let bin_path = work_dir.join("pass-sync-bin");
        let db_path = work_dir.join("sync.db");

        let go_bin = find_go_binary();
        let build = Command::new(&go_bin)
            .current_dir(&server_dir)
            .args(["build", "-o", bin_path.to_str().unwrap(), "./cmd/pass-sync"])
            .output()
            .expect("failed to invoke go build for pass-sync");
        assert!(
            build.status.success(),
            "go build failed: {}",
            String::from_utf8_lossy(&build.stderr)
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let addr = format!("127.0.0.1:{port}");

        let child = Command::new(&bin_path)
            .args([
                "serve",
                "--listen",
                &addr,
                "--db",
                db_path.to_str().unwrap(),
                "--trust-proxy=false",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn pass-sync serve");

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(resp) = http_request(&addr, "GET", "/healthz", None, &[], &[]) {
                if resp.status == 200 {
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "pass-sync server did not become healthy on {addr}"
            );
            thread::sleep(Duration::from_millis(50));
        }

        Self {
            bin_path,
            db_path,
            addr,
            child,
        }
    }

    fn add_device(&self, name: &str) -> String {
        let out = Command::new(&self.bin_path)
            .args([
                "device",
                "add",
                name,
                "--db",
                self.db_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "device add failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if let Some(tok) = line.trim().strip_prefix("Token:") {
                return tok.trim().to_string();
            }
        }
        panic!("Token not found in CLI output: {stdout}");
    }

    fn revoke_device(&self, name: &str) {
        let out = Command::new(&self.bin_path)
            .args([
                "device",
                "revoke",
                name,
                "--db",
                self.db_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "device revoke failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn rollback_version(&self, version: u64) {
        let out = Command::new(&self.bin_path)
            .args([
                "vault",
                "rollback",
                &version.to_string(),
                "--db",
                self.db_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "vault rollback failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn version_count(&self) -> usize {
        let out = Command::new(&self.bin_path)
            .args(["vault", "versions", "--db", self.db_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        stdout
            .lines()
            .skip(1) // header
            .filter(|l| !l.trim().is_empty())
            .count()
    }
}

fn find_go_binary() -> String {
    for candidate in ["go", "/opt/homebrew/bin/go", "/usr/local/bin/go"] {
        if Command::new(candidate)
            .arg("version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return candidate.to_string();
        }
    }
    panic!("go binary not found in PATH or /opt/homebrew/bin/go");
}

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<HttpResponse, std::io::Error> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad http response"))?;
    let head_str = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    let resp_body = raw[split + 4..].to_vec();
    Ok(HttpResponse {
        status,
        headers,
        body: resp_body,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum ClientSyncOutcome {
    Synced {
        pulled: u32,
        pushed: bool,
        etag: String,
    },
    NeedsNewPassword {
        remote_bytes: Vec<u8>,
        etag: String,
        server_epoch: u64,
    },
    Unauthorized,
    CorruptedOrWrongKey,
}

/// Mirrors the Phase 2 client sync state machine (GET -> merge_remote -> conditional PUT with up to 5 retries).
fn run_client_sync(addr: &str, token: &str, handle: &VaultHandle) -> ClientSyncOutcome {
    let mut total_pulled = 0u32;
    for _ in 0..5 {
        let local_epoch = handle.get_key_epoch().unwrap();
        let get = http_request(addr, "GET", "/v1/vault", Some(token), &[], &[]).unwrap();
        match get.status {
            401 => return ClientSyncOutcome::Unauthorized,
            404 => {
                let bytes = handle.export_encrypted_bytes().unwrap();
                let epoch_s = local_epoch.to_string();
                let put = http_request(
                    addr,
                    "PUT",
                    "/v1/vault",
                    Some(token),
                    &[("If-None-Match", "*"), ("X-Key-Epoch", &epoch_s)],
                    &bytes,
                )
                .unwrap();
                if put.status == 200 {
                    return ClientSyncOutcome::Synced {
                        pulled: total_pulled,
                        pushed: true,
                        etag: put.headers["etag"].clone(),
                    };
                }
                if put.status == 412 {
                    continue;
                }
                if put.status == 401 {
                    return ClientSyncOutcome::Unauthorized;
                }
                panic!("unexpected initial PUT status {}", put.status);
            }
            200 => {
                let etag = get.headers["etag"].clone();
                let server_epoch: u64 = get.headers["x-key-epoch"].parse().unwrap();
                if server_epoch > local_epoch {
                    return ClientSyncOutcome::NeedsNewPassword {
                        remote_bytes: get.body,
                        etag,
                        server_epoch,
                    };
                }
                if server_epoch < local_epoch {
                    let bytes = handle.export_encrypted_bytes().unwrap();
                    let epoch_s = local_epoch.to_string();
                    let put = http_request(
                        addr,
                        "PUT",
                        "/v1/vault",
                        Some(token),
                        &[("If-Match", &etag), ("X-Key-Epoch", &epoch_s)],
                        &bytes,
                    )
                    .unwrap();
                    if put.status == 200 {
                        return ClientSyncOutcome::Synced {
                            pulled: total_pulled,
                            pushed: true,
                            etag: put.headers["etag"].clone(),
                        };
                    }
                    if put.status == 412 || put.status == 409 {
                        continue;
                    }
                    panic!("unexpected newer-epoch PUT status {}", put.status);
                }

                let merged = match handle.merge_remote(get.body) {
                    Ok(m) => m,
                    Err(PassError::InvalidPassword) => {
                        return ClientSyncOutcome::CorruptedOrWrongKey
                    }
                    Err(e) => panic!("unexpected merge_remote error: {e}"),
                };
                total_pulled += merged.pulled;
                if !merged.local_ahead {
                    return ClientSyncOutcome::Synced {
                        pulled: total_pulled,
                        pushed: false,
                        etag,
                    };
                }

                let bytes = handle.export_encrypted_bytes().unwrap();
                let epoch_s = handle.get_key_epoch().unwrap().to_string();
                let put = http_request(
                    addr,
                    "PUT",
                    "/v1/vault",
                    Some(token),
                    &[("If-Match", &etag), ("X-Key-Epoch", &epoch_s)],
                    &bytes,
                )
                .unwrap();
                match put.status {
                    200 => {
                        return ClientSyncOutcome::Synced {
                            pulled: total_pulled,
                            pushed: true,
                            etag: put.headers["etag"].clone(),
                        }
                    }
                    412 | 409 => continue,
                    401 => return ClientSyncOutcome::Unauthorized,
                    other => panic!("unexpected PUT status {other}"),
                }
            }
            other => panic!("unexpected GET status {other}"),
        }
    }
    panic!("sync exceeded 5 retries");
}

fn draft(title: &str, folder: &str, password: &str) -> EntryDraft {
    EntryDraft {
        title: title.into(),
        subtitle: "".into(),
        category: "LOGIN".into(),
        folder: folder.into(),
        username: format!("user_{title}"),
        password: password.into(),
        website: format!("{}.example", title.to_lowercase()),
        extra_websites: vec![],
        totp_secret: "".into(),
        notes: "".into(),
    }
}

fn sorted_titles(h: &VaultHandle) -> Vec<String> {
    let mut t: Vec<String> = h
        .list_entry_summaries(String::new())
        .unwrap()
        .into_iter()
        .map(|e| e.title)
        .collect();
    t.sort();
    t
}

#[test]
fn e2e_sync_concurrent_412_rotation_revoke_interrupt_rollback_and_corruption() {
    let dir = tempdir().unwrap();
    let srv = LiveSyncServer::start(dir.path());
    let tok_mac = srv.add_device("Mac");
    let tok_android = srv.add_device("Android");

    let mac_path = dir.path().join("mac").join("vault.passvault");
    let android_path = dir.path().join("android").join("vault.passvault");

    // 1. Initial upload from Mac (404 -> PUT If-None-Match: *)
    let mac = VaultHandle::create(mac_path.to_string_lossy().to_string(), PW_1.into()).unwrap();
    let shared_entry = mac.add_entry(draft("GitHub", "Work", "pw-gh-1")).unwrap();
    mac.create_folder("TempFolder".into()).unwrap();

    let res = run_client_sync(&srv.addr, &tok_mac, &mac);
    let etag_v1 = match res {
        ClientSyncOutcome::Synced {
            pulled: 0,
            pushed: true,
            etag,
        } => etag,
        other => panic!("expected initial push, got {other:?}"),
    };
    assert_eq!(srv.version_count(), 1);

    // Second idle sync from Mac must NOT push a new version (local_ahead == false)
    let idle = run_client_sync(&srv.addr, &tok_mac, &mac);
    assert!(matches!(
        idle,
        ClientSyncOutcome::Synced {
            pulled: 0,
            pushed: false,
            ..
        }
    ));
    assert_eq!(srv.version_count(), 1);

    // Android connects: downloads initial vault and imports via core into 0700 subdir
    let init_get =
        http_request(&srv.addr, "GET", "/v1/vault", Some(&tok_android), &[], &[]).unwrap();
    assert_eq!(init_get.status, 200);
    let android = VaultHandle::import_remote_vault(
        android_path.to_string_lossy().to_string(),
        init_get.body,
        PW_1.into(),
    )
    .unwrap();
    assert_eq!(sorted_titles(&android), vec!["GitHub"]);

    // 2. Concurrent edits + explicit 412 Precondition Failed + retry loop
    mac.add_entry(draft("Stripe", "Finance", "pw-stripe"))
        .unwrap();
    mac.delete_folder("TempFolder".into()).unwrap();
    android
        .add_entry(draft("Linear", "Work", "pw-linear"))
        .unwrap();

    // Mac pushes first against etag_v1 -> 200
    let mac_push = run_client_sync(&srv.addr, &tok_mac, &mac);
    assert!(matches!(
        mac_push,
        ClientSyncOutcome::Synced { pushed: true, .. }
    ));
    assert_eq!(srv.version_count(), 2);

    // Android tries stale PUT with etag_v1 -> explicitly receives 412
    let stale_put = http_request(
        &srv.addr,
        "PUT",
        "/v1/vault",
        Some(&tok_android),
        &[("If-Match", &etag_v1), ("X-Key-Epoch", "0")],
        &android.export_encrypted_bytes().unwrap(),
    )
    .unwrap();
    assert_eq!(stale_put.status, 412);

    // Android runs full retry sync loop -> pulls Stripe + TempFolder deletion, pushes merged state
    let android_sync = run_client_sync(&srv.addr, &tok_android, &android);
    assert!(matches!(
        android_sync,
        ClientSyncOutcome::Synced { pulled, pushed: true, .. } if pulled >= 2
    ));
    assert_eq!(srv.version_count(), 3);

    // Mac pulls merged state; local_ahead == false -> no extra version created
    let mac_pull = run_client_sync(&srv.addr, &tok_mac, &mac);
    assert!(matches!(
        mac_pull,
        ClientSyncOutcome::Synced {
            pulled: 1,
            pushed: false,
            ..
        }
    ));
    assert_eq!(srv.version_count(), 3);
    assert_eq!(sorted_titles(&mac), vec!["GitHub", "Linear", "Stripe"]);
    assert_eq!(sorted_titles(&android), vec!["GitHub", "Linear", "Stripe"]);
    assert_eq!(mac.list_folders().unwrap(), vec!["Finance", "Work"]);
    assert_eq!(android.list_folders().unwrap(), vec!["Finance", "Work"]);

    // 3. Master password rotation on Mac while Android has offline changes
    android
        .add_entry(draft("OfflineAndroid", "Mobile", "pw-mobile"))
        .unwrap();
    mac.change_master_password(PW_1.into(), PW_2.into())
        .unwrap();
    assert_eq!(mac.get_key_epoch().unwrap(), 1);
    mac.delete_entry(shared_entry.id.clone()).unwrap();
    mac.add_entry(draft("AfterRotateMac", "Work", "pw-rot"))
        .unwrap();

    let mac_rot_push = run_client_sync(&srv.addr, &tok_mac, &mac);
    let etag_rot = match mac_rot_push {
        ClientSyncOutcome::Synced {
            pushed: true, etag, ..
        } => etag,
        other => panic!("expected rotated push, got {other:?}"),
    };

    // Old-key PUT from Android MUST be rejected with 409 Conflict
    let stale_epoch_put = http_request(
        &srv.addr,
        "PUT",
        "/v1/vault",
        Some(&tok_android),
        &[("If-Match", &etag_rot), ("X-Key-Epoch", "0")],
        &android.export_encrypted_bytes().unwrap(),
    )
    .unwrap();
    assert_eq!(stale_epoch_put.status, 409);

    // Android sync detects server_epoch (1) > local_epoch (0) and asks for new password
    let (rot_bytes, rot_etag) = match run_client_sync(&srv.addr, &tok_android, &android) {
        ClientSyncOutcome::NeedsNewPassword {
            remote_bytes,
            etag,
            server_epoch: 1,
        } => (remote_bytes, etag),
        other => panic!("expected NeedsNewPassword, got {other:?}"),
    };

    // User enters new password on Android -> adopts new key while keeping OfflineAndroid
    let adopt = android
        .merge_remote_with_new_password(rot_bytes, PW_2.into())
        .unwrap();
    assert!(adopt.local_ahead);
    assert_eq!(android.get_key_epoch().unwrap(), 1);

    // Android pushes merged vault encrypted with the NEW key (X-Key-Epoch: 1)
    let push_after_adopt = http_request(
        &srv.addr,
        "PUT",
        "/v1/vault",
        Some(&tok_android),
        &[("If-Match", &rot_etag), ("X-Key-Epoch", "1")],
        &android.export_encrypted_bytes().unwrap(),
    )
    .unwrap();
    assert_eq!(push_after_adopt.status, 200);
    let etag_after_adopt = push_after_adopt.headers["etag"].clone();

    // Mac pulls Android's offline entry cleanly on the new key
    let mac_post_rot = run_client_sync(&srv.addr, &tok_mac, &mac);
    assert!(matches!(
        mac_post_rot,
        ClientSyncOutcome::Synced { pulled, pushed: false, .. } if pulled >= 1
    ));
    let expected_titles = vec!["AfterRotateMac", "Linear", "OfflineAndroid", "Stripe"];
    assert_eq!(sorted_titles(&mac), expected_titles);
    assert_eq!(sorted_titles(&android), expected_titles);

    // 4. Interrupted PUT mid-stream does not corrupt server state
    {
        let mut raw_stream = TcpStream::connect(&srv.addr).unwrap();
        let req_head = format!(
            "PUT /v1/vault HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {tok_mac}\r\nIf-Match: {etag_after_adopt}\r\nX-Key-Epoch: 1\r\nContent-Length: 65536\r\n\r\n",
            srv.addr
        );
        raw_stream.write_all(req_head.as_bytes()).unwrap();
        raw_stream.write_all(&[0x42; 128]).unwrap();
        raw_stream.flush().unwrap();
        drop(raw_stream); // abrupt TCP close mid-body
    }
    thread::sleep(Duration::from_millis(100));
    let after_interrupt = run_client_sync(&srv.addr, &tok_mac, &mac);
    assert!(matches!(
        after_interrupt,
        ClientSyncOutcome::Synced { pulled: 0, pushed: false, ref etag } if etag == &etag_after_adopt
    ));

    // 5. Server returns a STALE version (rolled back to version 4 before Android's OfflineAndroid)
    srv.rollback_version(4);
    // Mac still has OfflineAndroid + epoch 1, so sync detects local_ahead and repairs server without losing data
    let mac_after_stale = run_client_sync(&srv.addr, &tok_mac, &mac);
    let etag_repaired = match mac_after_stale {
        ClientSyncOutcome::Synced {
            pulled: 0,
            pushed: true,
            etag,
        } => etag,
        other => panic!("expected Mac to push ahead of stale rollback, got {other:?}"),
    };
    assert_eq!(sorted_titles(&mac), expected_titles);

    // 6. Server returns a CORRUPTED blob -> client rejects it fail-closed without damaging local vault
    let corrupt_put = http_request(
        &srv.addr,
        "PUT",
        "/v1/vault",
        Some(&tok_mac),
        &[("If-Match", &etag_repaired), ("X-Key-Epoch", "1")],
        b"PASS\x01corrupted-garbage-not-valid-ciphertext-at-all-1234567890",
    )
    .unwrap();
    assert_eq!(corrupt_put.status, 200);
    assert_eq!(
        run_client_sync(&srv.addr, &tok_mac, &mac),
        ClientSyncOutcome::CorruptedOrWrongKey
    );
    // Local vault remains completely intact
    assert_eq!(sorted_titles(&mac), expected_titles);

    // 7. Revoked device token -> 401 Unauthorized, local vault stays usable
    srv.revoke_device("Android");
    assert_eq!(
        run_client_sync(&srv.addr, &tok_android, &android),
        ClientSyncOutcome::Unauthorized
    );
    assert_eq!(sorted_titles(&android), expected_titles);
}
