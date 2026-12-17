import AppKit
import Foundation
import SafariServices

private final class ProfileSession {
    var handle: VaultHandle?
    var lastUptime: TimeInterval = ProcessInfo.processInfo.systemUptime
    var lastWall: Date = Date()

    func enforceLockState(timeout: TimeInterval) {
        guard let h = handle else { return }
        let expired = (ProcessInfo.processInfo.systemUptime - lastUptime >= timeout)
            || (Date().timeIntervalSince(lastWall) >= timeout)
        if expired || !h.isUnlocked() {
            lock()
        }
    }

    func touch() {
        lastUptime = ProcessInfo.processInfo.systemUptime
        lastWall = Date()
    }

    func lock() {
        handle?.lock()
        handle = nil
    }
}

private final class SafariVaultSessionManager: @unchecked Sendable {
    static let shared = SafariVaultSessionManager()

    private let lock = NSLock()
    private let workQueue = DispatchQueue(label: "dev.mxwq.pass.safari-handler", qos: .userInitiated)
    private var sessions: [String: ProfileSession] = [:]
    private let idleTimeout: TimeInterval = 15 * 60

    private init() {
        NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willSleepNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.lockAll()
        }
        DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"),
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.lockAll()
        }
    }

    func lockAll() {
        lock.lock()
        for session in sessions.values {
            session.lock()
        }
        sessions.removeAll()
        lock.unlock()
    }

    func processAsync(profileKey: String, message: [String: Any], completion: @escaping ([String: Any]) -> Void) {
        let action = message["action"] as? String ?? ""

        // Actions that may trigger interactive LocalAuthentication (Touch ID) run asynchronously.
        if action == "unlock_touch_id" {
            Task {
                let reply = await self.handleTouchIDUnlock(profileKey: profileKey)
                completion(reply)
            }
            return
        }

        let uvRequired = (message["user_verification"] as? String) == "required"
        if uvRequired && (action == "passkey_create" || action == "passkey_sign") {
            let rpID = (message["rp_id"] as? String ?? "this site")
            Task {
                do {
                    try await KeychainService.shared.verifyUserPresence(
                        reason: "Verify identity for passkey on \(rpID)"
                    )
                    self.workQueue.async {
                        completion(self.processSync(profileKey: profileKey, message: message, userVerified: true))
                    }
                } catch KeychainError.canceled {
                    completion(["ok": false, "error": "User verification canceled", "error_code": "NotAllowedError"])
                } catch {
                    completion(["ok": false, "error": error.localizedDescription, "error_code": "UserVerificationRequired"])
                }
            }
            return
        }

        workQueue.async {
            let reply = self.processSync(profileKey: profileKey, message: message, userVerified: false)
            completion(reply)
        }
    }

    private func handleTouchIDUnlock(profileKey: String) async -> [String: Any] {
        let path = VaultConfig.sharedVaultPath
        do {
            let keyData = try await KeychainService.shared.loadBiometricKey(reason: "Unlock Pass in Safari")
            let opened = try VaultHandle.openWithKey(path: path, rawKey: keyData)
            lock.lock()
            let session = sessionLocked(for: profileKey)
            session.lock()
            session.handle = opened
            session.touch()
            lock.unlock()
            return ok(["unlocked": true])
        } catch KeychainError.canceled {
            return err("Touch ID canceled")
        } catch PassError.NotFound {
            return err("Vault file not found")
        } catch PassError.InvalidPassword {
            return err("Stored Touch ID key is outdated; unlock Pass.app with master password")
        } catch {
            return err(error.localizedDescription)
        }
    }

    private func sessionLocked(for profileKey: String) -> ProfileSession {
        if let existing = sessions[profileKey] {
            existing.enforceLockState(timeout: idleTimeout)
            return existing
        }
        let created = ProfileSession()
        sessions[profileKey] = created
        return created
    }

    private func processSync(profileKey: String, message: [String: Any], userVerified: Bool) -> [String: Any] {
        let action = message["action"] as? String ?? ""
        let path = VaultConfig.sharedVaultPath

        if action == "unlock" {
            guard let pw = message["master_password"] as? String, !pw.isEmpty else {
                return err("Missing master_password")
            }
            do {
                let opened = try VaultHandle.openWithPassword(path: path, masterPassword: pw)
                lock.lock()
                let session = sessionLocked(for: profileKey)
                session.lock()
                session.handle = opened
                session.touch()
                lock.unlock()
                return ok(["unlocked": true])
            } catch PassError.NotFound {
                return err("Vault file not found")
            } catch PassError.InvalidPassword {
                return err("Wrong master password")
            } catch {
                return err(error.localizedDescription)
            }
        }

        lock.lock()
        defer { lock.unlock() }

        let session = sessionLocked(for: profileKey)
        switch action {
        case "status":
            return ok([
                "vault_exists": vaultExists(path: path),
                "unlocked": session.handle != nil,
                "touch_id_supported": KeychainService.shared.hasStoredBiometricKey,
            ])

        case "lock":
            session.lock()
            return ok(["unlocked": false])

        case "list":
            guard let handle = session.handle else { return err("Vault is locked") }
            let domain = Self.normalizeHost(message["domain"] as? String ?? "")
            let query = String((message["query"] as? String ?? "").prefix(128))
            do {
                let entries = try handle.listEntrySummaries(query: query)
                session.touch()
                var summaries: [[String: Any]] = entries.map { e in
                    let matched = Self.hostsMatch(domain: domain, entryHost: Self.normalizeHost(e.website))
                        || e.extraWebsites.contains { Self.hostsMatch(domain: domain, entryHost: Self.normalizeHost($0)) }
                    return [
                        "id": e.id,
                        "title": e.title,
                        "subtitle": e.subtitle,
                        "username": e.username,
                        "website": e.website,
                        "has_totp": e.hasTotp,
                        "matched": matched,
                    ]
                }
                summaries.sort { lhs, rhs in
                    let lm = lhs["matched"] as? Bool ?? false
                    let rm = rhs["matched"] as? Bool ?? false
                    if lm != rm { return lm }
                    let lt = (lhs["title"] as? String ?? "").lowercased()
                    let rt = (rhs["title"] as? String ?? "").lowercased()
                    return lt < rt
                }
                return ok(["entries": summaries])
            } catch PassError.Locked {
                session.lock()
                return err("Vault is locked")
            } catch {
                return err("Failed to list entries")
            }

        case "get":
            guard let handle = session.handle else { return err("Vault is locked") }
            guard let entryID = message["entry_id"] as? String, entryID.count <= 64 else {
                return err("Invalid entry_id")
            }
            do {
                let e = try handle.getEntry(id: entryID)
                session.touch()
                var data: [String: Any] = [
                    "id": e.id,
                    "title": e.title,
                    "username": e.username,
                    "password": e.password,
                    "website": e.website,
                ]
                if !e.totpSecret.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                   let totp = try? generateTotp(secretOrUri: e.totpSecret) {
                    data["totp"] = [
                        "code": totp.code,
                        "remaining_seconds": totp.remainingSeconds,
                        "period": totp.period,
                    ]
                }
                return ok(data)
            } catch PassError.Locked {
                session.lock()
                return err("Vault is locked")
            } catch PassError.EntryNotFound {
                return err("Entry not found")
            } catch {
                return err("Failed to read entry")
            }

        case "generate":
            let rawLength = (message["length"] as? NSNumber)?.intValue ?? 20
            let clamped = max(6, min(128, rawLength))
            let pw = generateSecurePassword(
                options: PasswordOptions(
                    length: UInt32(clamped),
                    uppercase: true,
                    lowercase: true,
                    digits: true,
                    symbols: true
                )
            )
            return ok(["password": pw])

        case "passkey_list":
            guard let handle = session.handle else { return err("Vault is locked") }
            do {
                let list = try handle.listPasskeys().map(Self.encodePasskeySummary)
                session.touch()
                return ok(["passkeys": list])
            } catch PassError.Locked {
                session.lock()
                return err("Vault is locked")
            } catch {
                return err("Failed to list passkeys")
            }

        case "passkey_find":
            guard let handle = session.handle else { return err("Vault is locked") }
            let rpID = (message["rp_id"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let originHost = (message["origin_host"] as? String ?? rpID).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !rpID.isEmpty, rpID.count <= 253, validatePasskeyRpId(rpId: rpID, host: originHost) else {
                return err("Invalid rp_id (PSL rejected)")
            }
            let allow = ((message["allow_credentials"] as? [String]) ?? [])
                .prefix(64)
                .filter { $0.count <= 256 }
            do {
                let list = try handle.findPasskeysForRp(rpId: rpID, allowCredentialIds: Array(allow))
                    .map(Self.encodePasskeySummary)
                session.touch()
                return ok(["passkeys": list])
            } catch PassError.Locked {
                session.lock()
                return err("Vault is locked")
            } catch {
                return err("Failed to query passkeys")
            }

        case "passkey_create":
            guard let handle = session.handle else { return err("Vault is locked") }
            let rpID = (message["rp_id"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let originHost = (message["origin_host"] as? String ?? rpID).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !rpID.isEmpty, rpID.count <= 253, validatePasskeyRpId(rpId: rpID, host: originHost) else {
                return err("Invalid rp_id (PSL rejected)")
            }
            let rpName = String((message["rp_name"] as? String ?? rpID).prefix(256))
            let userID = String((message["user_id"] as? String ?? "").prefix(128))
            let userName = String((message["user_name"] as? String ?? "").prefix(256))
            let userDisplayName = String((message["user_display_name"] as? String ?? userName).prefix(256))
            let exclude = ((message["exclude_credentials"] as? [String]) ?? [])
                .prefix(64)
                .filter { $0.count <= 256 }
            do {
                let c = try handle.createPasskey(
                    rpId: rpID,
                    rpName: rpName,
                    userIdB64url: userID,
                    userName: userName,
                    userDisplayName: userDisplayName,
                    excludeCredentialIds: Array(exclude),
                    userVerified: userVerified
                )
                session.touch()
                return ok([
                    "credential_id": c.credentialId,
                    "attestation_object_b64url": c.attestationObjectB64url,
                    "authenticator_data_b64url": c.authenticatorDataB64url,
                    "public_key_spki_b64url": c.publicKeySpkiB64url,
                ])
            } catch PassError.Locked {
                session.lock()
                return err("Vault is locked")
            } catch PassError.AlreadyExists {
                return ["ok": false, "error": "Credential already registered", "error_code": "InvalidStateError"]
            } catch PassError.Passkey(let msg) {
                return err(msg)
            } catch {
                return err("Failed to create passkey")
            }

        case "passkey_sign":
            guard let handle = session.handle else { return err("Vault is locked") }
            let credID = message["credential_id"] as? String ?? ""
            let rpID = (message["rp_id"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let clientData = message["client_data_json"] as? String ?? ""
            guard !credID.isEmpty, credID.count <= 256,
                  !rpID.isEmpty, rpID.count <= 253,
                  !clientData.isEmpty, clientData.count <= 4096 else {
                return err("Invalid passkey_sign parameters")
            }
            do {
                let a = try handle.signPasskey(
                    credentialId: credID,
                    rpId: rpID,
                    clientDataJsonB64url: clientData,
                    userVerified: userVerified
                )
                session.touch()
                return ok([
                    "credential_id": a.credentialId,
                    "authenticator_data_b64url": a.authenticatorDataB64url,
                    "signature_b64url": a.signatureB64url,
                    "user_handle_b64url": a.userHandleB64url,
                ])
            } catch PassError.Locked {
                session.lock()
                return err("Vault is locked")
            } catch PassError.Passkey(let msg) {
                return err(msg)
            } catch PassError.EntryNotFound {
                return err("Passkey not found")
            } catch {
                return err("Failed to sign passkey")
            }

        case "passkey_delete":
            guard let handle = session.handle else { return err("Vault is locked") }
            guard let pkID = message["entry_id"] as? String, pkID.count <= 64 else {
                return err("Invalid entry_id")
            }
            do {
                try handle.deletePasskey(id: pkID)
                session.touch()
                return ok(["deleted": true])
            } catch PassError.Locked {
                session.lock()
                return err("Vault is locked")
            } catch PassError.EntryNotFound {
                return err("Passkey not found")
            } catch {
                return err("Failed to delete passkey")
            }

        default:
            return err("Unknown action")
        }
    }

    private func ok(_ data: [String: Any]) -> [String: Any] {
        ["ok": true, "data": data]
    }

    private func err(_ message: String) -> [String: Any] {
        ["ok": false, "error": message]
    }

    private static func encodePasskeySummary(_ p: PasskeySummary) -> [String: Any] {
        [
            "id": p.id,
            "credential_id": p.credentialId,
            "rp_id": p.rpId,
            "rp_name": p.rpName,
            "user_name": p.userName,
            "user_display_name": p.userDisplayName,
            "sign_count": p.signCount,
            "created_at": p.createdAt,
            "updated_at": p.updatedAt,
        ]
    }

    private static func normalizeHost(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let comps = URLComponents(string: candidate),
              let host = comps.host?.lowercased(),
              !host.isEmpty else {
            return ""
        }
        return host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
    }

    private static func hostsMatch(domain: String, entryHost: String) -> Bool {
        guard !domain.isEmpty, !entryHost.isEmpty else { return false }
        if domain == entryHost { return true }
        if validatePasskeyRpId(rpId: entryHost, host: domain) { return true }
        if validatePasskeyRpId(rpId: domain, host: entryHost) { return true }
        return false
    }
}

final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem
        let message = item?.userInfo?[SFExtensionMessageKey] as? [String: Any] ?? [:]
        let profileKey: String
        if #available(macOS 14.0, *), let profile = item?.userInfo?[SFExtensionProfileKey] as? UUID {
            profileKey = profile.uuidString
        } else {
            profileKey = "default"
        }

        SafariVaultSessionManager.shared.processAsync(profileKey: profileKey, message: message) { replyPayload in
            let response = NSExtensionItem()
            response.userInfo = [SFExtensionMessageKey: replyPayload]
            context.completeRequest(returningItems: [response], completionHandler: nil)
        }
    }
}
