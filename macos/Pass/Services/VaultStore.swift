import AppKit
import CoreGraphics
import Foundation
import Observation
import UniformTypeIdentifiers

struct FolderTreeNode: Identifiable {
    let path: String
    let name: String
    let depth: Int
    let children: [FolderTreeNode]
    let entries: [VaultEntry]
    let totalEntryCount: Int

    var id: String { path.lowercased() }
}

@MainActor
@Observable
final class VaultStore {
    static let shared = VaultStore()

    var isUnlocked = false
    var hasExistingVault = false
    var entries: [VaultEntry] = []
    var passkeys: [PasskeySummary] = []
    var savedFolders: [String] = []
    var collapsedFolders: Set<String> = Set(UserDefaults.standard.stringArray(forKey: "pass.collapsedFolders") ?? [])
    var searchQuery = ""
    var selectedFolder: String? = nil
    var selectedEntryID: String?
    var isEditing = false
    var isCreating = false
    var isCreatingFolder = false
    var isShowingSettings = false
    var isBusy = false
    var errorMessage: String?
    var toastMessage: String?
    var biometryEnabled = false
    var biometryHardwareBacked = false
    var shouldAutoPromptBiometry = true

    private var handle: VaultHandle?
    private var authTask: Task<Void, Never>?
    private var toastTask: Task<Void, Never>?
    private var idleTask: Task<Void, Never>?
    private var lockEpoch: UInt64 = 0
    private var sleepObserver: NSObjectProtocol?
    private var screenLockObserver: NSObjectProtocol?
    private var activeObserver: NSObjectProtocol?

    private init() {
        refreshStatus()
        sleepObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willSleepNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                if AppSettings.shared.lockOnSleep { self?.lock() }
            }
        }
        screenLockObserver = DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                if AppSettings.shared.lockOnSleep { self?.lock() }
            }
        }
        activeObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.syncIfExternalChanges() }
        }
    }

    private func startIdleMonitor() {
        idleTask?.cancel()
        idleTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30))
                guard let self, self.isUnlocked else { break }
                let minutes = AppSettings.shared.autoLockMinutes
                guard minutes > 0 else { continue }
                let anyInput = CGEventType(rawValue: ~0) ?? .keyDown
                let idle = CGEventSource.secondsSinceLastEventType(
                    .combinedSessionState,
                    eventType: anyInput
                )
                if idle >= TimeInterval(minutes * 60) {
                    self.lock()
                    break
                }
            }
        }
    }

    private func syncIfExternalChanges() {
        guard isUnlocked, let handle else { return }
        do {
            if try handle.syncFromDisk() {
                reloadEntries(selectID: selectedEntryID)
            }
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {}
    }

    var folders: [String] {
        var seen: [String: String] = [:]
        for folder in savedFolders {
            let trimmed = folder.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let key = trimmed.lowercased()
            if seen[key] == nil {
                seen[key] = trimmed
            }
        }
        for entry in entries {
            let trimmed = entry.folder.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let key = trimmed.lowercased()
            if seen[key] == nil {
                seen[key] = trimmed
            }
        }
        return seen.values.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    func entryCount(inFolder folder: String) -> Int {
        entries.filter {
            $0.folder.trimmingCharacters(in: .whitespacesAndNewlines)
                .caseInsensitiveCompare(folder) == .orderedSame
        }.count
    }

    /// Top most frequently used usernames, emails, and phone numbers across the vault.
    var frequentUsernames: [String] {
        var counts: [String: (display: String, count: Int)] = [:]
        for entry in entries {
            let trimmed = entry.username.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let key = trimmed.lowercased()
            if var existing = counts[key] {
                existing.count += 1
                counts[key] = existing
            } else {
                counts[key] = (trimmed, 1)
            }
        }
        return counts.values
            .sorted { lhs, rhs in
                if lhs.count != rhs.count { return lhs.count > rhs.count }
                return lhs.display.localizedCaseInsensitiveCompare(rhs.display) == .orderedAscending
            }
            .prefix(6)
            .map(\.display)
    }

    static func identifierKind(for raw: String) -> (label: String, icon: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.contains("@"), let at = trimmed.firstIndex(of: "@"),
           trimmed[trimmed.index(after: at)...].contains(".") {
            return ("EMAIL", "envelope.fill")
        }
        let digits = trimmed.filter(\.isNumber)
        let allowedPhoneChars = CharacterSet(charactersIn: "0123456789+()- .")
        if digits.count >= 7,
           trimmed.unicodeScalars.allSatisfy({ allowedPhoneChars.contains($0) }) {
            return ("PHONE", "phone.fill")
        }
        return ("USERNAME", "person.fill")
    }

    func isFolderExpanded(_ path: String) -> Bool {
        if !searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return true
        }
        return !collapsedFolders.contains(path.lowercased())
    }

    func toggleFolder(_ path: String) {
        let key = path.lowercased()
        if collapsedFolders.contains(key) {
            collapsedFolders.remove(key)
        } else {
            collapsedFolders.insert(key)
        }
        UserDefaults.standard.set(Array(collapsedFolders), forKey: "pass.collapsedFolders")
    }

    func expandFolder(_ path: String) {
        let parts = path.split(separator: "/").map(String.init)
        guard !parts.isEmpty else { return }
        var acc = ""
        var changed = false
        for seg in parts {
            acc = acc.isEmpty ? seg : "\(acc)/\(seg)"
            if collapsedFolders.remove(acc.lowercased()) != nil {
                changed = true
            }
        }
        if changed {
            UserDefaults.standard.set(Array(collapsedFolders), forKey: "pass.collapsedFolders")
        }
    }

    var filteredEntries: [VaultEntry] {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return entries }
        return entries.filter {
            $0.title.lowercased().contains(q)
                || $0.subtitle.lowercased().contains(q)
                || $0.username.lowercased().contains(q)
                || $0.website.lowercased().contains(q)
                || $0.extraWebsites.contains { $0.lowercased().contains(q) }
                || $0.category.lowercased().contains(q)
                || $0.folder.lowercased().contains(q)
        }
    }

    var rootEntries: [VaultEntry] {
        filteredEntries.filter {
            $0.folder.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    var folderTree: [FolderTreeNode] {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var entriesByFolder: [String: [VaultEntry]] = [:]
        for entry in filteredEntries {
            let norm = Self.normalizeFolderPath(entry.folder)
            guard !norm.isEmpty else { continue }
            entriesByFolder[norm.lowercased(), default: []].append(entry)
        }

        // Collect every folder path and its ancestors
        var canonicalByKey: [String: String] = [:]
        var childrenByParent: [String: [String]] = [:]

        func register(_ raw: String) {
            let norm = Self.normalizeFolderPath(raw)
            guard !norm.isEmpty else { return }
            var acc = ""
            for seg in norm.split(separator: "/").map(String.init) {
                let parentKey = acc.lowercased()
                acc = acc.isEmpty ? seg : "\(acc)/\(seg)"
                let key = acc.lowercased()
                if canonicalByKey[key] == nil {
                    canonicalByKey[key] = acc
                    childrenByParent[parentKey, default: []].append(key)
                }
            }
        }

        for folder in folders {
            register(folder)
        }

        func build(key: String, depth: Int) -> FolderTreeNode? {
            guard let path = canonicalByKey[key] else { return nil }
            let name = path.split(separator: "/").last.map(String.init) ?? path
            let childKeys = (childrenByParent[key] ?? []).sorted { a, b in
                let na = canonicalByKey[a] ?? a
                let nb = canonicalByKey[b] ?? b
                return na.localizedCaseInsensitiveCompare(nb) == .orderedAscending
            }
            let childNodes = childKeys.compactMap { build(key: $0, depth: depth + 1) }
            let directEntries = entriesByFolder[key] ?? []
            let total = directEntries.count + childNodes.reduce(0) { $0 + $1.totalEntryCount }

            if !q.isEmpty && total == 0 && !name.lowercased().contains(q) {
                return nil
            }
            return FolderTreeNode(
                path: path,
                name: name,
                depth: depth,
                children: childNodes,
                entries: directEntries,
                totalEntryCount: total
            )
        }

        let topKeys = (childrenByParent[""] ?? []).sorted { a, b in
            let na = canonicalByKey[a] ?? a
            let nb = canonicalByKey[b] ?? b
            return na.localizedCaseInsensitiveCompare(nb) == .orderedAscending
        }
        return topKeys.compactMap { build(key: $0, depth: 0) }
    }

    private static func normalizeFolderPath(_ raw: String) -> String {
        raw.split(separator: "/")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .joined(separator: "/")
    }

    var filteredPasskeys: [PasskeySummary] {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return passkeys }
        return passkeys.filter {
            $0.rpName.lowercased().contains(q)
                || $0.rpId.lowercased().contains(q)
                || $0.userName.lowercased().contains(q)
                || $0.userDisplayName.lowercased().contains(q)
        }
    }

    var selectedEntry: VaultEntry? {
        if let selectedEntryID,
           let match = filteredEntries.first(where: { $0.id == selectedEntryID }) {
            return match
        }
        return filteredEntries.first
    }

    var canUseTouchID: Bool {
        KeychainService.shared.isBiometryAvailable
    }

    func refreshStatus() {
        hasExistingVault = vaultExists(path: VaultConfig.vaultPath)
        biometryEnabled = KeychainService.shared.hasStoredBiometricKey
        biometryHardwareBacked = KeychainService.shared.isHardwareBacked
    }

    func openSettings() {
        isEditing = false
        isCreating = false
        isShowingSettings = true
    }

    func createVault(masterPassword: String, enableTouchID: Bool, seedSamples: Bool) {
        guard !isBusy else { return }
        do {
            try validateMasterPasswordStrength(password: masterPassword)
        } catch PassError.WeakPassword(let reason) {
            errorMessage = reason
            return
        } catch {
            errorMessage = error.localizedDescription
            return
        }

        errorMessage = nil
        isBusy = true
        shouldAutoPromptBiometry = false
        VaultConfig.ensureVaultDirectory()
        let path = VaultConfig.vaultPath
        let epoch = lockEpoch

        authTask?.cancel()
        authTask = Task {
            do {
                let result = try await Task.detached(priority: .userInitiated) {
                    let created = try VaultHandle.create(path: path, masterPassword: masterPassword)
                    if seedSamples {
                        try created.seedSampleEntries()
                    }
                    let list = try created.listEntries()
                    let pkList = try created.listPasskeys()
                    let keyData: Data? = enableTouchID ? try created.exportDerivedKey() : nil
                    return (created, list, pkList, keyData)
                }.value

                guard !Task.isCancelled, self.lockEpoch == epoch else {
                    result.0.lock()
                    self.isBusy = false
                    return
                }

                self.handle = result.0
                self.entries = result.1
                self.passkeys = result.2
                self.selectedEntryID = result.1.first(where: { $0.title == "Framer" })?.id ?? result.1.first?.id
                self.hasExistingVault = true
                self.isUnlocked = true
                self.isBusy = false
                self.startIdleMonitor()

                if let keyData = result.3 {
                    do {
                        try KeychainService.shared.saveBiometricKey(keyData)
                        self.biometryEnabled = true
                        self.biometryHardwareBacked = KeychainService.shared.isHardwareBacked
                    } catch {
                        self.showToast("Vault created (Touch ID unavailable)")
                    }
                }
            } catch PassError.WeakPassword(let reason) {
                self.errorMessage = reason
                self.isBusy = false
            } catch {
                self.errorMessage = error.localizedDescription
                self.isBusy = false
            }
        }
    }

    func unlock(masterPassword: String) {
        guard !isBusy, !masterPassword.isEmpty else { return }
        errorMessage = nil
        isBusy = true
        shouldAutoPromptBiometry = false
        let path = VaultConfig.vaultPath
        let epoch = lockEpoch

        authTask?.cancel()
        authTask = Task {
            do {
                let result = try await Task.detached(priority: .userInitiated) {
                    let opened = try VaultHandle.openWithPassword(path: path, masterPassword: masterPassword)
                    let list = try opened.listEntries()
                    let pkList = try opened.listPasskeys()
                    return (opened, list, pkList)
                }.value

                guard !Task.isCancelled, self.lockEpoch == epoch else {
                    result.0.lock()
                    self.isBusy = false
                    return
                }

                self.handle = result.0
                self.entries = result.1
                self.passkeys = result.2
                self.selectedEntryID = result.1.first?.id
                self.isUnlocked = true
                self.isBusy = false
                self.errorMessage = nil
                self.biometryEnabled = KeychainService.shared.hasStoredBiometricKey
                self.biometryHardwareBacked = KeychainService.shared.isHardwareBacked
                self.startIdleMonitor()
            } catch PassError.NotFound {
                self.errorMessage = "Vault file not found."
                self.isBusy = false
            } catch PassError.InvalidPassword {
                self.errorMessage = "Wrong master password."
                self.isBusy = false
            } catch PassError.Storage(let msg) {
                self.errorMessage = "Storage error: \(msg)"
                self.isBusy = false
            } catch PassError.Serialization {
                self.errorMessage = "Vault file is corrupted (a .bak backup may exist)."
                self.isBusy = false
            } catch PassError.Crypto(let msg) {
                self.errorMessage = "Crypto error: \(msg)"
                self.isBusy = false
            } catch {
                self.errorMessage = error.localizedDescription
                self.isBusy = false
            }
        }
    }

    func unlockWithTouchID() {
        guard !isBusy else { return }
        errorMessage = nil
        isBusy = true
        shouldAutoPromptBiometry = false
        let path = VaultConfig.vaultPath
        let epoch = lockEpoch

        authTask?.cancel()
        authTask = Task {
            do {
                let keyData = try await KeychainService.shared.loadBiometricKey()
                guard !Task.isCancelled, self.lockEpoch == epoch else {
                    self.isBusy = false
                    return
                }
                let result = try await Task.detached(priority: .userInitiated) {
                    let opened = try VaultHandle.openWithKey(path: path, rawKey: keyData)
                    let list = try opened.listEntries()
                    let pkList = try opened.listPasskeys()
                    return (opened, list, pkList)
                }.value

                guard !Task.isCancelled, self.lockEpoch == epoch else {
                    result.0.lock()
                    self.isBusy = false
                    return
                }

                self.handle = result.0
                self.entries = result.1
                self.passkeys = result.2
                self.selectedEntryID = result.1.first?.id
                self.isUnlocked = true
                self.isBusy = false
                self.errorMessage = nil
                self.startIdleMonitor()
            } catch KeychainError.canceled {
                self.isBusy = false
            } catch PassError.InvalidPassword {
                self.errorMessage = "Stored Touch ID key is outdated. Unlock with master password."
                self.isBusy = false
            } catch PassError.Storage(let msg) {
                self.errorMessage = "Storage error: \(msg)"
                self.isBusy = false
            } catch {
                self.errorMessage = error.localizedDescription
                self.isBusy = false
            }
        }
    }

    func changeMasterPassword(
        currentPassword: String,
        newPassword: String,
        completion: @escaping (Result<Void, Error>) -> Void
    ) {
        guard let handle else {
            completion(.failure(PassError.Locked(message: "Vault is locked")))
            return
        }
        let reSaveTouchID = biometryEnabled
        Task {
            do {
                let newKey: Data? = try await Task.detached(priority: .userInitiated) {
                    try handle.changeMasterPassword(
                        currentPassword: currentPassword,
                        newPassword: newPassword
                    )
                    return reSaveTouchID ? try handle.exportDerivedKey() : nil
                }.value

                if let newKey {
                    try? KeychainService.shared.saveBiometricKey(newKey)
                    self.biometryHardwareBacked = KeychainService.shared.isHardwareBacked
                }
                self.showToast("Master password updated")
                completion(.success(()))
            } catch {
                completion(.failure(error))
            }
        }
    }

    func importApplePasswords(intoFolder folder: String = "", completion: @escaping (Result<ImportSummary, Error>) -> Void) {
        guard let handle else {
            completion(.failure(PassError.Locked(message: "Vault is locked")))
            return
        }
        let panel = NSOpenPanel()
        panel.title = "Import from Apple Passwords"
        panel.message = "Select the CSV or CXF JSON file exported from Apple Passwords."
        panel.allowedContentTypes = [.commaSeparatedText, .json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            let content = try String(contentsOf: url, encoding: .utf8)
            let ext = url.pathExtension.lowercased()
            let summary: ImportSummary
            if ext == "json" {
                summary = try handle.importCxfJson(jsonContent: content, targetFolder: folder)
            } else {
                summary = try handle.importApplePasswordsCsv(csvContent: content, targetFolder: folder)
            }
            reloadEntries(selectID: selectedEntryID)
            showToast("Imported \(summary.importedEntries) passwords")
            completion(.success(summary))
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
            completion(.failure(PassError.Locked(message: "Vault is locked")))
        } catch {
            completion(.failure(error))
        }
    }

    func exportEncryptedBackup() {
        guard let handle else { return }
        let panel = NSSavePanel()
        panel.title = "Export Encrypted Vault Backup"
        panel.nameFieldStringValue = "pass-backup-\(Self.dateStamp()).passvault"
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try handle.exportEncryptedBackup(destPath: url.path)
            showToast("Encrypted backup saved")
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func exportJsonBackup(currentPassword: String, completion: @escaping (Result<Void, Error>) -> Void) {
        guard let handle else {
            completion(.failure(PassError.Locked(message: "Vault is locked")))
            return
        }
        let panel = NSSavePanel()
        panel.title = "Export Plaintext JSON Backup"
        panel.nameFieldStringValue = "pass-export-\(Self.dateStamp()).json"
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else {
            completion(.success(()))
            return
        }
        Task {
            do {
                try await Task.detached(priority: .userInitiated) {
                    try handle.exportJsonBackup(currentPassword: currentPassword, destPath: url.path)
                }.value
                self.showToast("JSON export saved (keep it safe!)")
                completion(.success(()))
            } catch {
                completion(.failure(error))
            }
        }
    }

    func toggleTouchID() {
        if biometryEnabled {
            KeychainService.shared.deleteBiometricKey()
            biometryEnabled = false
            biometryHardwareBacked = false
            showToast("Touch ID disabled")
        } else {
            guard let handle else { return }
            do {
                let keyData = try handle.exportDerivedKey()
                try KeychainService.shared.saveBiometricKey(keyData)
                biometryEnabled = true
                biometryHardwareBacked = KeychainService.shared.isHardwareBacked
                showToast(biometryHardwareBacked ? "Touch ID enabled (Hardware)" : "Touch ID enabled")
            } catch {
                showToast(error.localizedDescription)
            }
        }
    }

    func lock(bumpGlobalEpoch: Bool = true) {
        lockEpoch &+= 1
        authTask?.cancel()
        authTask = nil
        idleTask?.cancel()
        idleTask = nil
        toastTask?.cancel()
        toastTask = nil

        if bumpGlobalEpoch {
            handle?.lockAllSessions()
        } else {
            handle?.lock()
        }
        handle = nil
        entries = []
        passkeys = []
        savedFolders = []
        selectedEntryID = nil
        selectedFolder = nil
        searchQuery = ""
        isEditing = false
        isCreating = false
        isCreatingFolder = false
        isShowingSettings = false
        isUnlocked = false
        isBusy = false
        errorMessage = nil
        toastMessage = nil
        shouldAutoPromptBiometry = false
        SecureClipboard.shared.clearImmediatelyIfOwned()
    }

    func addEntry(_ draft: EntryDraft) {
        guard let handle else { return }
        do {
            let entry = try handle.addEntry(draft: draft)
            reloadEntries(selectID: entry.id)
            isCreating = false
            showToast("Entry saved")
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func createFolder(_ name: String) {
        guard let handle else { return }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        do {
            let created = try handle.createFolder(name: trimmed)
            isCreatingFolder = false
            expandFolder(created)
            reloadEntries(selectID: selectedEntryID)
            showToast("Folder \"\(created)\" created")
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func moveFolder(_ sourcePath: String, intoParent targetParent: String) {
        guard let handle else { return }
        do {
            let moved = try handle.moveFolder(sourcePath: sourcePath, targetParent: targetParent)
            if moved.caseInsensitiveCompare(sourcePath) == .orderedSame {
                return
            }
            if !targetParent.isEmpty {
                expandFolder(targetParent)
            }
            expandFolder(moved)
            reloadEntries(selectID: selectedEntryID)
            showToast(targetParent.isEmpty ? "Moved to root" : "Moved to \(targetParent)")
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func moveEntry(id: String, toFolder folder: String) {
        guard let entry = entries.first(where: { $0.id == id }) else { return }
        let currentNorm = Self.normalizeFolderPath(entry.folder)
        let targetNorm = Self.normalizeFolderPath(folder)
        guard currentNorm.caseInsensitiveCompare(targetNorm) != .orderedSame else { return }
        moveEntry(entry, toFolder: targetNorm)
        if !targetNorm.isEmpty {
            expandFolder(targetNorm)
        }
    }

    @discardableResult
    func handleDrop(payloads: [String], ontoFolder targetFolder: String) -> Bool {
        var handled = false
        for raw in payloads {
            if raw.hasPrefix("entry:") {
                let id = String(raw.dropFirst("entry:".count))
                moveEntry(id: id, toFolder: targetFolder)
                handled = true
            } else if raw.hasPrefix("folder:") {
                let src = String(raw.dropFirst("folder:".count))
                moveFolder(src, intoParent: targetFolder)
                handled = true
            }
        }
        return handled
    }

    func renameFolder(from oldName: String, to newName: String) {
        guard let handle else { return }
        let trimmed = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        do {
            let renamed = try handle.renameFolder(oldName: oldName, newName: trimmed)
            if selectedFolder?.caseInsensitiveCompare(oldName) == .orderedSame {
                selectedFolder = renamed
            }
            reloadEntries(selectID: selectedEntryID)
            showToast("Folder renamed")
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func deleteFolder(_ name: String) {
        guard let handle else { return }
        do {
            try handle.deleteFolder(name: name)
            if selectedFolder?.caseInsensitiveCompare(name) == .orderedSame {
                selectedFolder = nil
            }
            reloadEntries(selectID: selectedEntryID)
            showToast("Folder deleted (entries kept)")
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func moveEntry(_ entry: VaultEntry, toFolder folder: String) {
        guard let handle else { return }
        let draft = EntryDraft(
            title: entry.title,
            subtitle: entry.subtitle,
            category: entry.category,
            folder: folder,
            username: entry.username,
            password: entry.password,
            website: entry.website,
            extraWebsites: entry.extraWebsites,
            totpSecret: entry.totpSecret,
            notes: entry.notes
        )
        do {
            let updated = try handle.updateEntry(id: entry.id, draft: draft)
            reloadEntries(selectID: updated.id)
            showToast(folder.isEmpty ? "Removed from folder" : "Moved to \(folder)")
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func updateEntry(id: String, draft: EntryDraft) {
        guard let handle else { return }
        do {
            let entry = try handle.updateEntry(id: id, draft: draft)
            reloadEntries(selectID: entry.id)
            isEditing = false
            showToast("Entry updated")
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func deleteEntry(id: String) {
        guard let handle else { return }
        do {
            try handle.deleteEntry(id: id)
            reloadEntries(selectID: nil)
            isEditing = false
            showToast("Entry deleted")
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func deletePasskey(id: String) {
        guard let handle else { return }
        do {
            try handle.deletePasskey(id: id)
            passkeys = (try? handle.listPasskeys()) ?? []
            showToast("Passkey deleted")
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func copyUsername(_ entry: VaultEntry) {
        SecureClipboard.shared.copy(entry.username, sensitive: false)
        showToast("Username copied")
    }

    func copyPassword(_ entry: VaultEntry) {
        let s = AppSettings.shared
        let clearSec = s.secureCopyEnabled ? TimeInterval(s.clipboardClearSeconds) : 0
        SecureClipboard.shared.copy(entry.password, sensitive: s.secureCopyEnabled, clearAfter: clearSec)
        if s.secureCopyEnabled && s.clipboardClearSeconds > 0 {
            showToast("Password copied (clears in \(s.clipboardClearSeconds)s)")
        } else {
            showToast("Password copied")
        }
    }

    func copyTotp(_ entry: VaultEntry) {
        guard !entry.totpSecret.isEmpty else { return }
        do {
            let totp = try generateTotp(secretOrUri: entry.totpSecret)
            let s = AppSettings.shared
            let clearSec = s.secureCopyEnabled ? TimeInterval(s.clipboardClearSeconds) : 0
            SecureClipboard.shared.copy(totp.code, sensitive: s.secureCopyEnabled, clearAfter: clearSec)
            showToast("2FA code copied")
        } catch {
            showToast("Invalid 2FA secret")
        }
    }

    func copyAllCredentials(_ entry: VaultEntry) {
        let snippet = """
        \(entry.title) (\(entry.website))
        Username: \(entry.username)
        Password: \(entry.password)
        """
        let s = AppSettings.shared
        let clearSec = s.secureCopyEnabled ? TimeInterval(s.clipboardClearSeconds) : 0
        SecureClipboard.shared.copy(snippet, sensitive: s.secureCopyEnabled, clearAfter: clearSec)
        if s.secureCopyEnabled && s.clipboardClearSeconds > 0 {
            showToast("Credentials copied (clears in \(s.clipboardClearSeconds)s)")
        } else {
            showToast("Credentials copied")
        }
    }

    func findMatchingEntry(username: String, password: String, excludingID: String? = nil) -> VaultEntry? {
        guard !password.isEmpty else { return nil }
        let userTrim = username.trimmingCharacters(in: .whitespacesAndNewlines)
        return entries.first { entry in
            if let excludingID, entry.id == excludingID { return false }
            guard entry.password == password else { return false }
            if !userTrim.isEmpty {
                return entry.username.trimmingCharacters(in: .whitespacesAndNewlines)
                    .caseInsensitiveCompare(userTrim) == .orderedSame
            }
            return password.count >= 6
        }
    }

    func addWebsites(_ urls: [String], to entry: VaultEntry) {
        guard let handle else { return }
        let cleaned = urls
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !cleaned.isEmpty else { return }
        do {
            let updated = try handle.addWebsitesToEntry(id: entry.id, websites: cleaned)
            reloadEntries(selectID: updated.id)
            isCreating = false
            isEditing = false
            showToast("Website added to \(updated.title)")
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func openWebsite(_ entry: VaultEntry) {
        openWebsiteURL(entry.website)
    }

    func openWebsiteURL(_ rawUrl: String) {
        let raw = rawUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return }
        let urlString = raw.contains("://") ? raw : "https://\(raw)"
        guard let url = URL(string: urlString),
              let scheme = url.scheme?.lowercased(),
              (scheme == "https" || scheme == "http"),
              let host = url.host,
              !host.isEmpty else {
            showToast("Only http/https URLs can be opened")
            return
        }
        NSWorkspace.shared.open(url)
    }

    func showToast(_ message: String) {
        toastTask?.cancel()
        toastMessage = message
        toastTask = Task {
            try? await Task.sleep(for: .seconds(2.2))
            if !Task.isCancelled {
                self.toastMessage = nil
            }
        }
    }

    private func reloadEntries(selectID: String?) {
        guard let handle else { return }
        if let list = try? handle.listEntries() {
            entries = list
            passkeys = (try? handle.listPasskeys()) ?? []
            savedFolders = (try? handle.listFolders()) ?? []

            if let currentFolder = selectedFolder,
               !folders.contains(where: { $0.caseInsensitiveCompare(currentFolder) == .orderedSame }) {
                selectedFolder = nil
            }

            let visible = filteredEntries
            if let selectID, visible.contains(where: { $0.id == selectID }) {
                selectedEntryID = selectID
            } else if let current = selectedEntryID, visible.contains(where: { $0.id == current }) {
                selectedEntryID = current
            } else {
                if isEditing {
                    isEditing = false
                }
                selectedEntryID = visible.first?.id
            }
            // TODO(apple-dev-paid): Re-enable AutoFillSync.sync(entries: list) once PassAutoFill.appex is signed and embedded.
        }
    }

    private static func dateStamp() -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: Date())
    }
}
