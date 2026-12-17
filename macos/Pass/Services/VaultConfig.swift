import Darwin
import Foundation

enum VaultConfig {
    // TODO(apple-dev-paid): Enable App Group container sharing once PassAutoFill is signed with a paid Apple Developer Team.
    static let appGroupID: String? = nil // "group.dev.mxwq.pass"
    static let vaultFileName = "vault.passvault"
    static let keychainService = "dev.mxwq.pass.vault-key"
    static let keychainAccount = "default-vault"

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

    static var vaultURL: URL {
        vaultDirectoryURL.appendingPathComponent(vaultFileName)
    }

    static var vaultPath: String {
        vaultURL.path
    }

    static func ensureVaultDirectory() {
        let dir = vaultDirectoryURL
        if !FileManager.default.fileExists(atPath: dir.path) {
            try? FileManager.default.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } else {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        }
    }
}
