import Foundation
import LocalAuthentication
import Security

enum KeychainError: LocalizedError {
    case biometryUnavailable
    case saveFailed(OSStatus)
    case readFailed(OSStatus)
    case canceled
    case authFailed(String)

    var errorDescription: String? {
        switch self {
        case .biometryUnavailable:
            return "Touch ID is not available on this Mac."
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
    private static let modeKey = "pass.biometric.keychain.mode" // "dp" | "legacy"
    private static let ioQueue = DispatchQueue(label: "dev.mxwq.pass.keychain", qos: .userInitiated)

    private init() {}

    var isBiometryAvailable: Bool {
        let context = LAContext()
        var error: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }

    var isHardwareBacked: Bool {
        hasDataProtectionItem
    }

    var hasStoredBiometricKey: Bool {
        hasDataProtectionItem || hasLegacyItem
    }

    func saveBiometricKey(_ keyData: Data) throws {
        deleteBiometricKey()

        // 1. Prefer Data Protection Keychain with hardware-enforced Touch ID ACL (requires signed build).
        if let dpStatus = trySaveDataProtection(keyData), dpStatus == errSecSuccess {
            UserDefaults.standard.set("dp", forKey: Self.modeKey)
            return
        }

        // 2. Fallback for local unsigned builds: Login Keychain gated by explicit LAContext Touch ID.
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.keychainService,
            kSecAttrAccount as String: Self.legacyAccount,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: keyData,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.saveFailed(status)
        }
        UserDefaults.standard.set("legacy", forKey: Self.modeKey)
    }

    func loadBiometricKey(reason: String = "Unlock Pass Vault") async throws -> Data {
        if hasDataProtectionItem {
            return try await loadDataProtectionKeyAsync(reason: reason)
        }

        try await verifyUserPresence(reason: reason, biometricsOnly: true)

        return try await withCheckedThrowingContinuation { cont in
            Self.ioQueue.async {
                let query: [String: Any] = [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: VaultConfig.keychainService,
                    kSecAttrAccount as String: Self.legacyAccount,
                    kSecReturnData as String: true,
                    kSecMatchLimit as String: kSecMatchLimitOne,
                ]
                var result: CFTypeRef?
                let status = SecItemCopyMatching(query as CFDictionary, &result)
                guard status == errSecSuccess, let data = result as? Data else {
                    cont.resume(throwing: KeychainError.readFailed(status))
                    return
                }
                cont.resume(returning: data)
            }
        }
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

        let legacyQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.keychainService,
            kSecAttrAccount as String: Self.legacyAccount,
        ]
        SecItemDelete(legacyQuery as CFDictionary)

        UserDefaults.standard.removeObject(forKey: Self.modeKey)
    }

    private var hasDataProtectionItem: Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.keychainService,
            kSecAttrAccount as String: VaultConfig.keychainAccount,
            kSecUseDataProtectionKeychain as String: true,
            kSecUseAuthenticationUI as String: kSecUseAuthenticationUIFail,
            kSecReturnAttributes as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    private var hasLegacyItem: Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.keychainService,
            kSecAttrAccount as String: Self.legacyAccount,
            kSecUseAuthenticationUI as String: kSecUseAuthenticationUIFail,
            kSecReturnAttributes as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    private func trySaveDataProtection(_ keyData: Data) -> OSStatus? {
        var cfError: Unmanaged<CFError>?
        let flags: SecAccessControlCreateFlags = isBiometryAvailable ? [.biometryCurrentSet] : [.userPresence]
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &cfError
        ) else {
            return nil
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: VaultConfig.keychainService,
            kSecAttrAccount as String: VaultConfig.keychainAccount,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessControl as String: accessControl,
            kSecValueData as String: keyData,
        ]
        return SecItemAdd(query as CFDictionary, nil)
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
