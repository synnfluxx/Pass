import Darwin
import Foundation

enum VaultConfig {
    // The app and sandboxed extensions share this path through their scoped
    // file entitlements. App Groups remain optional for paid signing.
    static let appGroupID: String? = nil // "group.dev.mxwq.pass"
    static let vaultFileName = "vault.passvault"
    static let settingsFileName = "settings.json"
    static let keychainService = "dev.mxwq.pass.vault-key"
    static let keychainAccount = "default-vault"
    static let syncTokenService = "dev.mxwq.pass.sync-token"
    static let syncTokenAccount = "default-sync-token"

    /// Thread-safe resolution of the real user home directory (even inside a sandboxed Safari extension).
    static let realHomeDirectory: String? = {
        var pwd = passwd()
        var result: UnsafeMutablePointer<passwd>?
        var bufSize = sysconf(_SC_GETPW_R_SIZE_MAX)
        if bufSize <= 0 { bufSize = 16384 }
        var buffer = [CChar](repeating: 0, count: bufSize)
        if getpwuid_r(getuid(), &pwd, &buffer, bufSize, &result) == 0,
           let pw = result,
           let dir = pw.pointee.pw_dir {
            return String(cString: dir)
        }
        return nil
    }()

    static var vaultDirectoryURL: URL {
        if let appGroupID,
           let groupURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) {
            return groupURL
        }
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return appSupport.appendingPathComponent("Pass", isDirectory: true)
    }

    /// Resolves vault path shared between Pass.app and PassSafariExtension without side effects.
    static var sharedVaultPath: String {
        if let appGroupID,
           let groupURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) {
            return groupURL.appendingPathComponent(vaultFileName).path
        }
        if let realHome = realHomeDirectory {
            return "\(realHome)/Library/Application Support/Pass/\(vaultFileName)"
        }
        return vaultURL.path
    }

    static var sharedSettingsPath: String {
        let dir = (sharedVaultPath as NSString).deletingLastPathComponent
        return (dir as NSString).appendingPathComponent(settingsFileName)
    }

    static func readSharedAutoLockMinutes(defaultMinutes: Int = 10) -> Int {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: sharedSettingsPath)),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let mins = obj["autoLockMinutes"] as? Int,
              mins >= 0 else {
            return defaultMinutes
        }
        return mins
    }

    static func writeSharedAutoLockMinutes(_ minutes: Int) {
        let payload: [String: Any] = ["autoLockMinutes": max(0, minutes)]
        guard let data = try? JSONSerialization.data(withJSONObject: payload) else { return }
        let url = URL(fileURLWithPath: sharedSettingsPath)
        let dir = url.deletingLastPathComponent()
        if !FileManager.default.fileExists(atPath: dir.path) {
            try? ensureVaultDirectory()
        }
        try? data.write(to: url, options: .atomic)
        _ = chmod(url.path, 0o600)
    }

    static var vaultURL: URL {
        vaultDirectoryURL.appendingPathComponent(vaultFileName)
    }

    static var vaultPath: String {
        vaultURL.path
    }

    /// Creates or validates the vault directory fail-closed: rejects symlinks, non-directories,
    /// wrong owner, or permissions wider than 0700.
    static func ensureVaultDirectory() throws {
        let dir = vaultDirectoryURL
        var st = stat()
        if lstat(dir.path, &st) == 0 {
            let fileType = st.st_mode & S_IFMT
            guard fileType == S_IFDIR else {
                throw NSError(
                    domain: "dev.mxwq.pass.storage",
                    code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "Vault directory path is not a regular directory (symlink rejected)."]
                )
            }
            guard st.st_uid == geteuid() else {
                throw NSError(
                    domain: "dev.mxwq.pass.storage",
                    code: 2,
                    userInfo: [NSLocalizedDescriptionKey: "Vault directory is not owned by the current user."]
                )
            }
            if (st.st_mode & 0o077) != 0 {
                guard chmod(dir.path, 0o700) == 0 else {
                    throw NSError(
                        domain: "dev.mxwq.pass.storage",
                        code: 3,
                        userInfo: [NSLocalizedDescriptionKey: "Vault directory permissions are too permissive and could not be restricted to 0700."]
                    )
                }
            }
        } else {
            try FileManager.default.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }
    }
}
