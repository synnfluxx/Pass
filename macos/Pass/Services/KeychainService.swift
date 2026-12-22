import Darwin
import Foundation
import LocalAuthentication
import Security

enum KeychainError: LocalizedError {
    case biometryUnavailable
    case hardwareKeychainUnavailable(OSStatus)
    case saveFailed(OSStatus)
    case readFailed(OSStatus)
    case canceled
    case authFailed(String)

    var errorDescription: String? {
        switch self {
        case .biometryUnavailable:
            return "Touch ID is not available on this Mac."
        case .hardwareKeychainUnavailable(let status):
            return "Hardware Data Protection Keychain unavailable (status \(status)). Touch ID requires a signed build with Keychain entitlement; insecure fallback is disabled."
        case .saveFailed(let status):
            return "Failed to save key to Keychain (status \(status))."
        case .readFailed(let status):
            return "Failed to read key from Keychain (status \(status))."
        case .canceled:
            return "Touch ID canceled."
        case .authFailed(let msg):
            return msg
        }
    }
}

final class KeychainService: @unchecked Sendable {
    static let shared = KeychainService()

    private static let legacyAccount = "default-vault-lacontext"
    private static let legacyModeKey = "pass.biometric.keychain.mode"
    private static let ioQueue = DispatchQueue(label: "dev.mxwq.pass.keychain", qos: .userInitiated)

    private init() {
        // Purge any insecure legacy Login Keychain item left over from earlier builds.
        purgeLegacyItem()
    }

    /// Overwrites a Swift Data buffer in place using C11 `memset_s` (cannot be optimized away).
    static func zeroize(_ data: inout Data) {
        let count = data.count
        guard count > 0 else { return }
        data.withUnsafeMutableBytes { rawBuf in
            if let base = rawBuf.baseAddress {
                _ = memset_s(base, count, 0, count)
            }
        }
        data.removeAll(keepingCapacity: false)
    }

    var isBiometryAvailable: Bool {
        let context = LAContext()
        var error: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }

    /// True if this Mac has Touch ID / biometric hardware, even when temporarily unavailable
    /// (for example in closed clamshell mode with an external display).
    var isBiometryHardwarePresent: Bool {
        let context = LAContext()
        var error: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            return true
        }
        return context.biometryType != .none
    }

    var biometryUnavailableReason: String? {
        let context = LAContext()
        var error: NSError?
        guard !context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            return nil
        }
        if let nsErr = error {
            let debug = (nsErr.userInfo[NSDebugDescriptionErrorKey] as? String) ?? ""
            if debug.localizedCaseInsensitiveContains("clamshell") {
                return "Touch ID is paused while MacBook lid is closed."
            }
            return nsErr.localizedDescription
        }
        return nil
    }

    var isHardwareBacked: Bool {
        hasDataProtectionItem
    }

    var hasStoredBiometricKey: Bool {
        hasDataProtectionItem
    }

    /// Stores the derived key strictly inside the hardware-enforced macOS Data Protection Keychain
    /// with a `SecAccessControl` biometry ACL. Never falls back to plain Login Keychain.
    func saveBiometricKey(_ keyData: Data) throws {
        guard isBiometryHardwarePresent else {
            throw KeychainError.biometryUnavailable
        }
        deleteBiometricKey()

        var cfError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.biometryCurrentSet],
            &cfError
        ) else {
            throw KeychainError.hardwareKeychainUnavailable(errSecParam)
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.keychainService,
            kSecAttrAccount as String: VaultConfig.keychainAccount,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessControl as String: accessControl,
            kSecValueData as String: keyData,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            if status == errSecMissingEntitlement {
                throw KeychainError.hardwareKeychainUnavailable(status)
            }
            throw KeychainError.saveFailed(status)
        }
    }

    func loadBiometricKey(reason: String = "Unlock Pass Vault") async throws -> Data {
        guard hasDataProtectionItem else {
            throw KeychainError.readFailed(errSecItemNotFound)
        }
        return try await loadDataProtectionKeyAsync(reason: reason)
    }

    /// Runs a real macOS LocalAuthentication check (Touch ID / password) for WebAuthn `userVerification: required`.
    func verifyUserPresence(reason: String, biometricsOnly: Bool = false) async throws {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        let policy: LAPolicy = biometricsOnly
            ? .deviceOwnerAuthenticationWithBiometrics
            : .deviceOwnerAuthentication
        var policyError: NSError?
        guard context.canEvaluatePolicy(policy, error: &policyError) else {
            throw KeychainError.biometryUnavailable
        }
        do {
            let ok = try await context.evaluatePolicy(policy, localizedReason: reason)
            guard ok else { throw KeychainError.canceled }
        } catch let laError as LAError {
            if laError.code == .userCancel || laError.code == .systemCancel || laError.code == .userFallback {
                throw KeychainError.canceled
            }
            throw KeychainError.authFailed(laError.localizedDescription)
        }
    }

    func deleteBiometricKey() {
        let dpQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.keychainService,
            kSecAttrAccount as String: VaultConfig.keychainAccount,
            kSecUseDataProtectionKeychain as String: true,
        ]
        SecItemDelete(dpQuery as CFDictionary)
        purgeLegacyItem()
    }

    // MARK: - Sync Bearer Token (Keychain-backed, no biometry prompt on background sync)

    var hasSyncToken: Bool {
        loadSyncToken() != nil
    }

    func saveSyncToken(_ token: String) throws {
        let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, var data = trimmed.data(using: .utf8) else {
            throw KeychainError.saveFailed(errSecParam)
        }
        defer { Self.zeroize(&data) }

        deleteSyncToken()

        let dpQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.syncTokenService,
            kSecAttrAccount as String: VaultConfig.syncTokenAccount,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: data,
        ]
        let dpStatus = SecItemAdd(dpQuery as CFDictionary, nil)
        if dpStatus == errSecSuccess {
            return
        }
        // Fallback to standard macOS Keychain for unsigned local dev builds without Data Protection entitlement.
        if dpStatus == errSecMissingEntitlement {
            let fallbackQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: VaultConfig.syncTokenService,
                kSecAttrAccount as String: VaultConfig.syncTokenAccount,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                kSecValueData as String: data,
            ]
            let fbStatus = SecItemAdd(fallbackQuery as CFDictionary, nil)
            guard fbStatus == errSecSuccess else {
                throw KeychainError.saveFailed(fbStatus)
            }
            return
        }
        throw KeychainError.saveFailed(dpStatus)
    }

    func loadSyncToken() -> String? {
        let dpQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.syncTokenService,
            kSecAttrAccount as String: VaultConfig.syncTokenAccount,
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let dpStatus = SecItemCopyMatching(dpQuery as CFDictionary, &result)
        if dpStatus == errSecSuccess, var data = result as? Data {
            defer { Self.zeroize(&data) }
            return String(data: data, encoding: .utf8)
        }

        let fallbackQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.syncTokenService,
            kSecAttrAccount as String: VaultConfig.syncTokenAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var fbResult: CFTypeRef?
        let fbStatus = SecItemCopyMatching(fallbackQuery as CFDictionary, &fbResult)
        if fbStatus == errSecSuccess, var data = fbResult as? Data {
            defer { Self.zeroize(&data) }
            return String(data: data, encoding: .utf8)
        }
        return nil
    }

    func deleteSyncToken() {
        let dpQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.syncTokenService,
            kSecAttrAccount as String: VaultConfig.syncTokenAccount,
            kSecUseDataProtectionKeychain as String: true,
        ]
        SecItemDelete(dpQuery as CFDictionary)

        let fallbackQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.syncTokenService,
            kSecAttrAccount as String: VaultConfig.syncTokenAccount,
        ]
        SecItemDelete(fallbackQuery as CFDictionary)
    }

    private func purgeLegacyItem() {
        let legacyQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.keychainService,
            kSecAttrAccount as String: Self.legacyAccount,
        ]
        SecItemDelete(legacyQuery as CFDictionary)
        UserDefaults.standard.removeObject(forKey: Self.legacyModeKey)
    }

    private var hasDataProtectionItem: Bool {
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.keychainService,
            kSecAttrAccount as String: VaultConfig.keychainAccount,
            kSecUseDataProtectionKeychain as String: true,
            kSecUseAuthenticationContext as String: ctx,
            kSecReturnAttributes as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    private func loadDataProtectionKeyAsync(reason: String) async throws -> Data {
        try await withCheckedThrowingContinuation { cont in
            Self.ioQueue.async {
                let context = LAContext()
                context.localizedReason = reason

                let query: [String: Any] = [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: VaultConfig.keychainService,
                    kSecAttrAccount as String: VaultConfig.keychainAccount,
                    kSecUseDataProtectionKeychain as String: true,
                    kSecReturnData as String: true,
                    kSecMatchLimit as String: kSecMatchLimitOne,
                    kSecUseAuthenticationContext as String: context,
                ]

                var result: CFTypeRef?
                let status = SecItemCopyMatching(query as CFDictionary, &result)
                if status == errSecUserCanceled {
                    cont.resume(throwing: KeychainError.canceled)
                    return
                }
                guard status == errSecSuccess, let data = result as? Data else {
                    cont.resume(throwing: KeychainError.readFailed(status))
                    return
                }
                cont.resume(returning: data)
            }
        }
    }
}
