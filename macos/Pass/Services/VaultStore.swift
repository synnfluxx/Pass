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
    let entries: [EntrySummary]
    let totalEntryCount: Int

    var id: String { path.lowercased() }
}

enum BackupRestoreResult {
    case merged(UInt32)
    case needsPassword(Data)
    case cancelled
    case failed(String)
}

@MainActor
@Observable
final class VaultStore {
    static let shared = VaultStore()
    private static let maxImportFileBytes = 16 * 1024 * 1024

    var isUnlocked = false
    var hasExistingVault = false
    @ObservationIgnored private var isBatchUpdating = false
    /// Metadata-only summaries; never stores passwords, TOTP secrets, or notes in list state.
    var entries: [EntrySummary] = [] {
        didSet {
            if !isBatchUpdating { rebuildAllCaches() }
        }
    }
    var passkeys: [PasskeySummary] = [] {
        didSet {
            if !isBatchUpdating { rebuildSearchCaches() }
        }
    }
    var savedFolders: [String] = [] {
        didSet {
            if !isBatchUpdating { rebuildAllCaches() }
        }
    }
    /// Cached derived collections rebuilt only when entries/folders/searchQuery change.
    private(set) var folders: [String] = []
    private(set) var frequentUsernames: [String] = []
    private(set) var filteredEntries: [EntrySummary] = []
    private(set) var rootEntries: [EntrySummary] = []
    private(set) var folderTree: [FolderTreeNode] = []
    private(set) var filteredPasskeys: [PasskeySummary] = []

    var collapsedFolders: Set<String> = Set(UserDefaults.standard.stringArray(forKey: "pass.collapsedFolders") ?? [])
    var searchQuery = "" {
        didSet {
            if oldValue != searchQuery {
                rebuildSearchCaches()
                refreshSelectedEntryDetail()
            }
        }
    }
    var selectedFolder: String? = nil
    var selectedEntryID: String? {
        didSet {
            if oldValue != selectedEntryID {
                selectedEntryDetail = nil
                refreshSelectedEntryDetail()
            }
        }
    }
    /// Full entry loaded strictly on demand for the currently selected item and cleared on selection/lock/mode changes.
    private(set) var selectedEntryDetail: VaultEntry?
    var isEditing = false
    var isCreating = false {
        didSet {
            if isCreating {
                selectedEntryDetail = nil
            } else if oldValue && !isShowingSettings {
                refreshSelectedEntryDetail()
            }
        }
    }
    var isCreatingFolder = false
    var isShowingSettings = false {
        didSet {
            if isShowingSettings {
                selectedEntryDetail = nil
            } else if oldValue && !isCreating {
                refreshSelectedEntryDetail()
            }
        }
    }
    var isBusy = false
    var errorMessage: String?
    var toastMessage: String?
    var biometryEnabled = false
    var biometryHardwareBacked = false
    var shouldAutoPromptBiometry = true

    var isSyncConfigured = false
    var isSyncing = false
    var syncErrorMessage: String?
    var syncLastSyncedAt: Date?
    var syncNeedsNewPassword: PendingPasswordRotation?
    var syncUnauthorized = false

    private var handle: VaultHandle?
    private var authTask: Task<Void, Never>?
    private var toastTask: Task<Void, Never>?
    private var idleTask: Task<Void, Never>?
    private var syncTask: Task<Void, Never>?
    private var syncDebounceTask: Task<Void, Never>?
    private var syncLocalDirty = false
    private var syncPendingResync = false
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
            Task { @MainActor in
                self?.syncIfExternalChanges()
                self?.syncNow(manual: false)
            }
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
        } catch {
            // Fail closed on lock epoch bump, vault deletion, or external tampering.
            lock(bumpGlobalEpoch: false)
        }
    }

    private func setSnapshot(
        entries: [EntrySummary],
        passkeys: [PasskeySummary],
        savedFolders: [String]
    ) {
        isBatchUpdating = true
        self.entries = entries
        self.passkeys = passkeys
        self.savedFolders = savedFolders
        isBatchUpdating = false
        rebuildAllCaches()
    }

    private func rebuildAllCaches() {
        var seenFolders: [String: String] = [:]
        for folder in savedFolders {
            let trimmed = folder.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let key = trimmed.lowercased()
            if seenFolders[key] == nil {
                seenFolders[key] = trimmed
            }
        }
        var usernameCounts: [String: (display: String, count: Int)] = [:]
        for entry in entries {
            let trimmedFolder = entry.folder.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedFolder.isEmpty {
                let fKey = trimmedFolder.lowercased()
                if seenFolders[fKey] == nil {
                    seenFolders[fKey] = trimmedFolder
                }
            }
            let trimmedUser = entry.username.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedUser.isEmpty {
                let uKey = trimmedUser.lowercased()
                if var existing = usernameCounts[uKey] {
                    existing.count += 1
                    usernameCounts[uKey] = existing
                } else {
                    usernameCounts[uKey] = (trimmedUser, 1)
                }
            }
        }
        folders = seenFolders.values.sorted {
            $0.localizedCaseInsensitiveCompare($1) == .orderedAscending
        }
        frequentUsernames = usernameCounts.values
            .sorted { lhs, rhs in
                if lhs.count != rhs.count { return lhs.count > rhs.count }
                return lhs.display.localizedCaseInsensitiveCompare(rhs.display) == .orderedAscending
            }
            .prefix(6)
            .map(\.display)

        rebuildSearchCaches()
    }

    private func rebuildSearchCaches() {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered: [EntrySummary]
        if q.isEmpty {
            filtered = entries
        } else {
            filtered = entries.filter {
                $0.title.lowercased().contains(q)
                    || $0.subtitle.lowercased().contains(q)
                    || $0.username.lowercased().contains(q)
                    || $0.website.lowercased().contains(q)
                    || $0.extraWebsites.contains { $0.lowercased().contains(q) }
                    || $0.category.lowercased().contains(q)
                    || $0.folder.lowercased().contains(q)
            }
        }
        filteredEntries = filtered
        rootEntries = filtered.filter {
            $0.folder.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }

        var entriesByFolder: [String: [EntrySummary]] = [:]
        for entry in filtered {
            let norm = Self.normalizeFolderPath(entry.folder)
            guard !norm.isEmpty else { continue }
            entriesByFolder[norm.lowercased(), default: []].append(entry)
        }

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
        folderTree = topKeys.compactMap { build(key: $0, depth: 0) }

        if q.isEmpty {
            filteredPasskeys = passkeys
        } else {
            filteredPasskeys = passkeys.filter {
                $0.rpName.lowercased().contains(q)
                    || $0.rpId.lowercased().contains(q)
                    || $0.userName.lowercased().contains(q)
                    || $0.userDisplayName.lowercased().contains(q)
            }
        }
    }

    func entryCount(inFolder folder: String) -> Int {
        entries.filter {
            $0.folder.trimmingCharacters(in: .whitespacesAndNewlines)
                .caseInsensitiveCompare(folder) == .orderedSame
        }.count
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

    private static func normalizeFolderPath(_ raw: String) -> String {
        raw.split(separator: "/")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .joined(separator: "/")
    }

    var selectedEntry: VaultEntry? {
        guard isUnlocked, !isCreating, !isShowingSettings else { return nil }
        guard let targetID = resolvedSelectedEntryID else { return nil }
        if selectedEntryDetail?.id == targetID {
            return selectedEntryDetail
        }
        return nil
    }

    private var resolvedSelectedEntryID: String? {
        if let selectedEntryID,
           filteredEntries.contains(where: { $0.id == selectedEntryID }) {
            return selectedEntryID
        }
        return filteredEntries.first?.id
    }

    private func refreshSelectedEntryDetail() {
        guard isUnlocked, !isCreating, !isShowingSettings, let handle else {
            selectedEntryDetail = nil
            return
        }
        guard let targetID = resolvedSelectedEntryID else {
            selectedEntryDetail = nil
            return
        }
        do {
            selectedEntryDetail = try handle.getEntry(id: targetID)
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            selectedEntryDetail = nil
        }
    }

    var canUseTouchID: Bool {
        KeychainService.shared.isBiometryHardwarePresent || biometryEnabled
    }

    var biometryStatusNote: String? {
        KeychainService.shared.biometryUnavailableReason
    }

    func refreshStatus() {
        hasExistingVault = vaultExists(path: VaultConfig.vaultPath)
        biometryEnabled = KeychainService.shared.hasStoredBiometricKey
        biometryHardwareBacked = KeychainService.shared.isHardwareBacked
        refreshSyncConfigState()
    }

    func refreshSyncConfigState() {
        let url = AppSettings.shared.syncServerURL.trimmingCharacters(in: .whitespacesAndNewlines)
        isSyncConfigured = !url.isEmpty && KeychainService.shared.hasSyncToken
        syncLastSyncedAt = AppSettings.shared.syncLastSyncedAt
    }

    func configureSync(
        serverURL: String,
        token: String,
        completion: @escaping (Result<Void, Error>) -> Void
    ) {
        let trimmedURL = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedToken = token.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            _ = try SyncService.validateEndpoint(baseURLString: trimmedURL)
            guard !trimmedToken.isEmpty else {
                throw SyncClientError.invalidURL("Device token cannot be empty.")
            }
            try KeychainService.shared.saveSyncToken(trimmedToken)
            AppSettings.shared.syncServerURL = trimmedURL
            AppSettings.shared.syncLastETag = nil
            syncUnauthorized = false
            syncErrorMessage = nil
            syncNeedsNewPassword = nil
            syncLocalDirty = true
            refreshSyncConfigState()
            if isUnlocked {
                syncNow(manual: true)
            }
            completion(.success(()))
        } catch {
            completion(.failure(error))
        }
    }

    func disconnectSync() {
        syncDebounceTask?.cancel()
        syncDebounceTask = nil
        syncTask?.cancel()
        syncTask = nil
        KeychainService.shared.deleteSyncToken()
        AppSettings.shared.syncServerURL = ""
        AppSettings.shared.syncLastSyncedAt = nil
        AppSettings.shared.syncLastETag = nil
        isSyncing = false
        syncLocalDirty = false
        syncPendingResync = false
        syncErrorMessage = nil
        syncNeedsNewPassword = nil
        syncUnauthorized = false
        refreshSyncConfigState()
        showToast("Sync disconnected")
    }

    func scheduleSyncAfterMutation() {
        guard isUnlocked, isSyncConfigured, !syncUnauthorized else { return }
        syncLocalDirty = true
        syncDebounceTask?.cancel()
        let epoch = lockEpoch
        syncDebounceTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(5))
            guard !Task.isCancelled, let self, self.isUnlocked, self.lockEpoch == epoch else { return }
            self.syncNow(manual: false)
        }
    }

    func syncNow(manual: Bool = true) {
        guard isUnlocked, let handle else { return }
        refreshSyncConfigState()
        guard isSyncConfigured else { return }
        if syncUnauthorized && !manual { return }
        if syncNeedsNewPassword != nil && !manual { return }

        if isSyncing {
            syncPendingResync = true
            return
        }

        let serverURL = AppSettings.shared.syncServerURL
        guard let token = KeychainService.shared.loadSyncToken() else {
            refreshSyncConfigState()
            return
        }

        syncDebounceTask?.cancel()
        syncDebounceTask = nil
        isSyncing = true
        syncErrorMessage = nil
        if manual {
            syncUnauthorized = false
        }

        let epoch = lockEpoch
        let dirty = syncLocalDirty
        let cachedETag = AppSettings.shared.syncLastETag
        syncLocalDirty = false

        syncTask = Task { [weak self] in
            let outcome = await SyncService.shared.sync(
                handle: handle,
                baseURLString: serverURL,
                token: token,
                cachedETag: cachedETag,
                localDirty: dirty
            )
            guard let self, !Task.isCancelled, self.lockEpoch == epoch else { return }
            self.applySyncOutcome(outcome, manual: manual)
        }
    }

    func completeSyncPasswordRotation(
        newPassword: String,
        completion: @escaping (Result<Void, Error>) -> Void
    ) {
        guard isUnlocked, let handle, let pending = syncNeedsNewPassword else {
            completion(.failure(PassError.Locked(message: "Vault is locked or no password rotation pending")))
            return
        }
        guard let token = KeychainService.shared.loadSyncToken() else {
            completion(.failure(SyncClientError.unauthorized))
            return
        }
        let serverURL = AppSettings.shared.syncServerURL
        let reSaveTouchID = biometryEnabled
        let epoch = lockEpoch
        isSyncing = true

        Task { [weak self] in
            let result = await SyncService.shared.completePasswordRotation(
                handle: handle,
                baseURLString: serverURL,
                token: token,
                pending: pending,
                newPassword: newPassword
            )
            guard let self, self.lockEpoch == epoch else { return }

            switch result {
            case .failure(let error):
                self.isSyncing = false
                completion(.failure(error))
            case .success(let outcome):
                if reSaveTouchID {
                    var exported = try? handle.exportKeyForKeychain(currentPassword: newPassword)
                    defer {
                        if var k = exported {
                            KeychainService.zeroize(&k)
                            exported = nil
                        }
                    }
                    if let keyData = exported {
                        do {
                            try KeychainService.shared.saveBiometricKey(keyData)
                            self.biometryHardwareBacked = KeychainService.shared.isHardwareBacked
                        } catch {
                            KeychainService.shared.deleteBiometricKey()
                            self.biometryEnabled = false
                            self.biometryHardwareBacked = false
                        }
                    }
                }
                self.syncNeedsNewPassword = nil
                self.reloadEntries(selectID: self.selectedEntryID)
                self.applySyncOutcome(outcome, manual: true)
                completion(.success(()))
            }
        }
    }

    private func applySyncOutcome(_ outcome: SyncOutcome, manual: Bool) {
        isSyncing = false
        switch outcome {
        case .synced(let pulled, let pushed, let etag):
            AppSettings.shared.syncLastETag = etag
            let now = Date()
            AppSettings.shared.syncLastSyncedAt = now
            syncLastSyncedAt = now
            syncErrorMessage = nil
            syncUnauthorized = false
            syncNeedsNewPassword = nil
            if pulled > 0 {
                reloadEntries(selectID: selectedEntryID)
            }
            if manual {
                if pulled > 0 && pushed {
                    showToast("Synced (\(pulled) pulled, changes pushed)")
                } else if pulled > 0 {
                    showToast("Synced (\(pulled) change\(pulled == 1 ? "" : "s") pulled)")
                } else if pushed {
                    showToast("Vault uploaded to sync server")
                } else {
                    showToast("Already up to date")
                }
            }
        case .upToDate:
            let now = Date()
            AppSettings.shared.syncLastSyncedAt = now
            syncLastSyncedAt = now
            syncErrorMessage = nil
            syncUnauthorized = false
            if manual {
                showToast("Already up to date")
            }
        case .needsNewMasterPassword(let pending):
            syncNeedsNewPassword = pending
            syncErrorMessage = "Master password was changed on another device. Enter the new password to sync."
            if manual {
                showToast("New master password required for sync")
            }
        case .unauthorized:
            syncUnauthorized = true
            syncErrorMessage = "Sync token was revoked or rejected. Reconnect in Settings."
            if manual {
                showToast("Sync unauthorized — check token")
            }
        case .vaultLocked:
            lock(bumpGlobalEpoch: false)
        case .failed(let msg):
            // Network/server errors never block local work.
            syncErrorMessage = msg
            if manual {
                showToast(msg)
            }
        }

        if syncPendingResync {
            syncPendingResync = false
            if isUnlocked && isSyncConfigured && !syncUnauthorized && syncNeedsNewPassword == nil {
                syncNow(manual: false)
            }
        }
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
        do {
            try VaultConfig.ensureVaultDirectory()
        } catch {
            errorMessage = error.localizedDescription
            isBusy = false
            return
        }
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
                    let list = try created.listEntrySummaries(query: "")
                    let pkList = try created.listPasskeys()
                    let folderList = try created.listFolders()
                    let keyData: Data? = enableTouchID
                        ? try created.exportKeyForKeychain(currentPassword: masterPassword)
                        : nil
                    return (created, list, pkList, folderList, keyData)
                }.value

                var exportedKey = result.4
                defer {
                    if var k = exportedKey {
                        KeychainService.zeroize(&k)
                        exportedKey = nil
                    }
                }

                guard !Task.isCancelled, self.lockEpoch == epoch else {
                    result.0.lock()
                    self.isBusy = false
                    return
                }

                self.handle = result.0
                self.setSnapshot(entries: result.1, passkeys: result.2, savedFolders: result.3)
                self.hasExistingVault = true
                self.isUnlocked = true
                self.isBusy = false
                self.selectedEntryID = result.1.first(where: { $0.title == "Framer" })?.id ?? result.1.first?.id
                self.refreshSelectedEntryDetail()
                self.startIdleMonitor()
                self.syncNow(manual: false)

                if let keyData = exportedKey {
                    do {
                        try KeychainService.shared.saveBiometricKey(keyData)
                        self.biometryEnabled = true
                        self.biometryHardwareBacked = KeychainService.shared.isHardwareBacked
                    } catch {
                        self.showToast("Vault created (Touch ID requires hardware Keychain ACL)")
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
        do {
            try VaultConfig.ensureVaultDirectory()
        } catch {
            errorMessage = error.localizedDescription
            return
        }
        isBusy = true
        shouldAutoPromptBiometry = false
        let path = VaultConfig.vaultPath
        let epoch = lockEpoch

        authTask?.cancel()
        authTask = Task {
            do {
                let result = try await Task.detached(priority: .userInitiated) {
                    let opened = try VaultHandle.openWithPassword(path: path, masterPassword: masterPassword)
                    let list = try opened.listEntrySummaries(query: "")
                    let pkList = try opened.listPasskeys()
                    let folderList = try opened.listFolders()
                    return (opened, list, pkList, folderList)
                }.value

                guard !Task.isCancelled, self.lockEpoch == epoch else {
                    result.0.lock()
                    self.isBusy = false
                    return
                }

                self.handle = result.0
                self.setSnapshot(entries: result.1, passkeys: result.2, savedFolders: result.3)
                self.isUnlocked = true
                self.isBusy = false
                self.errorMessage = nil
                self.selectedEntryID = result.1.first?.id
                self.refreshSelectedEntryDetail()
                self.biometryEnabled = KeychainService.shared.hasStoredBiometricKey
                self.biometryHardwareBacked = KeychainService.shared.isHardwareBacked
                self.startIdleMonitor()
                self.syncNow(manual: false)
            } catch PassError.NotFound {
                self.errorMessage = "Vault file not found."
                self.isBusy = false
            } catch PassError.InvalidPassword {
                self.errorMessage = "Wrong master password."
                self.isBusy = false
            } catch PassError.Storage(let msg) {
                self.errorMessage = Self.formatStorageError(msg)
                self.isBusy = false
            } catch PassError.Serialization {
                self.errorMessage = "Vault file is corrupted or unsupported. Restore from an encrypted backup if you have one."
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
        do {
            try VaultConfig.ensureVaultDirectory()
        } catch {
            errorMessage = error.localizedDescription
            return
        }
        isBusy = true
        shouldAutoPromptBiometry = false
        let path = VaultConfig.vaultPath
        let epoch = lockEpoch

        authTask?.cancel()
        authTask = Task {
            do {
                let result = try await Task.detached(priority: .userInitiated) {
                    var keyData = try await KeychainService.shared.loadBiometricKey()
                    defer { KeychainService.zeroize(&keyData) }
                    let opened = try VaultHandle.openWithKey(path: path, rawKey: keyData)
                    let list = try opened.listEntrySummaries(query: "")
                    let pkList = try opened.listPasskeys()
                    let folderList = try opened.listFolders()
                    return (opened, list, pkList, folderList)
                }.value

                guard !Task.isCancelled, self.lockEpoch == epoch else {
                    result.0.lock()
                    self.isBusy = false
                    return
                }

                self.handle = result.0
                self.setSnapshot(entries: result.1, passkeys: result.2, savedFolders: result.3)
                self.isUnlocked = true
                self.isBusy = false
                self.errorMessage = nil
                self.selectedEntryID = result.1.first?.id
                self.refreshSelectedEntryDetail()
                self.startIdleMonitor()
                self.syncNow(manual: false)
            } catch KeychainError.canceled {
                self.isBusy = false
            } catch PassError.InvalidPassword {
                self.errorMessage = "Stored Touch ID key is outdated. Unlock with master password."
                self.isBusy = false
            } catch PassError.Storage(let msg) {
                self.errorMessage = Self.formatStorageError(msg)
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
                var newKey: Data? = try await Task.detached(priority: .userInitiated) {
                    try handle.changeMasterPassword(
                        currentPassword: currentPassword,
                        newPassword: newPassword
                    )
                    return reSaveTouchID
                        ? try handle.exportKeyForKeychain(currentPassword: newPassword)
                        : nil
                }.value
                defer {
                    if var k = newKey {
                        KeychainService.zeroize(&k)
                        newKey = nil
                    }
                }

                if let keyToSave = newKey {
                    do {
                        try KeychainService.shared.saveBiometricKey(keyToSave)
                        self.biometryHardwareBacked = KeychainService.shared.isHardwareBacked
                    } catch {
                        KeychainService.shared.deleteBiometricKey()
                        self.biometryEnabled = false
                        self.biometryHardwareBacked = false
                    }
                }
                self.showToast("Master password updated")
                self.syncLocalDirty = true
                self.syncNow(manual: false)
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
            let content = try Self.readBoundedUTF8File(at: url, maxBytes: Self.maxImportFileBytes)
            let ext = url.pathExtension.lowercased()
            let summary: ImportSummary
            if ext == "json" {
                summary = try handle.importCxfJson(jsonContent: content, targetFolder: folder)
            } else {
                summary = try handle.importApplePasswordsCsv(csvContent: content, targetFolder: folder)
            }
            reloadEntries(selectID: selectedEntryID)
            showToast("Imported \(summary.importedEntries) passwords")
            if summary.importedEntries > 0 || summary.importedPasskeys > 0 {
                scheduleSyncAfterMutation()
            }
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
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func restoreOrMergeBackup(completion: @escaping (BackupRestoreResult) -> Void) {
        guard handle != nil else {
            completion(.failed("Vault is locked."))
            return
        }
        let panel = NSOpenPanel()
        panel.title = "Restore or Merge Encrypted Backup"
        panel.message = "Select a .passvault backup file. Its entries, folders, and passkeys will be merged into your vault."
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else {
            completion(.cancelled)
            return
        }
        do {
            let values = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
            guard values.isRegularFile ?? true else {
                completion(.failed("Selected path is not a regular file."))
                return
            }
            if let size = values.fileSize, size > Self.maxImportFileBytes {
                completion(.failed("Backup file exceeds the 16 MB limit."))
                return
            }
            let data = try Data(contentsOf: url, options: .mappedIfSafe)
            guard data.count <= Self.maxImportFileBytes else {
                completion(.failed("Backup file exceeds the 16 MB limit."))
                return
            }
            mergeEncryptedBackupData(data, password: nil, completion: completion)
        } catch {
            completion(.failed("Could not read backup file: \(error.localizedDescription)"))
        }
    }

    func mergeEncryptedBackupData(
        _ data: Data,
        password: String?,
        completion: @escaping (BackupRestoreResult) -> Void
    ) {
        guard let handle else {
            completion(.failed("Vault is locked."))
            return
        }
        Task {
            do {
                let changed: UInt32 = try await Task.detached(priority: .userInitiated) {
                    if let password {
                        return try handle.mergeEncryptedVaultWithPassword(
                            remoteBytes: data,
                            backupPassword: password
                        )
                    }
                    return try handle.mergeEncryptedVault(remoteBytes: data)
                }.value
                self.reloadEntries(selectID: nil)
                if changed == 0 {
                    self.showToast("Backup is already up to date")
                } else {
                    self.showToast("Restored \(changed) change\(changed == 1 ? "" : "s") from backup")
                    self.scheduleSyncAfterMutation()
                }
                completion(.merged(changed))
            } catch PassError.InvalidPassword {
                if password == nil {
                    completion(.needsPassword(data))
                } else {
                    completion(.failed("Wrong backup master password."))
                }
            } catch PassError.VaultMismatch {
                completion(.failed("This backup belongs to a different vault and cannot be merged here."))
            } catch PassError.Locked {
                self.lock(bumpGlobalEpoch: false)
                completion(.failed("Vault was locked."))
            } catch PassError.Serialization(let msg) {
                completion(.failed("Backup file is invalid or unsupported: \(msg)"))
            } catch PassError.Storage(let msg) {
                completion(.failed(Self.formatStorageError(msg)))
            } catch {
                completion(.failed(error.localizedDescription))
            }
        }
    }

    private static func formatStorageError(_ message: String) -> String {
        let lower = message.lowercased()
        if lower.contains("permissions") || lower.contains("0600") {
            return "Vault file has insecure permissions (expected 0600). Run: chmod 600 \"\(VaultConfig.vaultPath)\""
        }
        if lower.contains("not owned by current user") {
            return "Vault file is not owned by the current macOS user."
        }
        return "Storage error: \(message)"
    }

    func exportJsonBackup(currentPassword: String, completion: @escaping (Result<Void, Error>) -> Void) {
        guard let handle else {
            completion(.failure(PassError.Locked(message: "Vault is locked")))
            return
        }
        let panel = NSSavePanel()
        panel.title = "Export Plaintext JSON Backup"
        panel.message = "Warning: JSON exports are unencrypted. File mode is set to 0600 — remove after moving to secure storage."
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

    func disableTouchID() {
        KeychainService.shared.deleteBiometricKey()
        biometryEnabled = false
        biometryHardwareBacked = false
        showToast("Touch ID disabled")
    }

    func enableTouchID(currentPassword: String, completion: @escaping (Result<Void, Error>) -> Void) {
        guard let handle else {
            completion(.failure(PassError.Locked(message: "Vault is locked")))
            return
        }
        Task {
            do {
                var keyData = try await Task.detached(priority: .userInitiated) {
                    try handle.exportKeyForKeychain(currentPassword: currentPassword)
                }.value
                defer { KeychainService.zeroize(&keyData) }

                try KeychainService.shared.saveBiometricKey(keyData)
                self.biometryEnabled = true
                self.biometryHardwareBacked = KeychainService.shared.isHardwareBacked
                self.showToast("Touch ID enabled (Hardware ACL)")
                completion(.success(()))
            } catch PassError.Locked {
                self.lock(bumpGlobalEpoch: false)
                completion(.failure(PassError.Locked(message: "Vault is locked")))
            } catch {
                completion(.failure(error))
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
        syncDebounceTask?.cancel()
        syncDebounceTask = nil
        syncTask?.cancel()
        syncTask = nil
        isSyncing = false
        syncLocalDirty = false
        syncPendingResync = false
        syncNeedsNewPassword = nil

        if bumpGlobalEpoch {
            try? handle?.lockAllSessions()
        } else {
            handle?.lock()
        }
        handle = nil
        selectedEntryDetail = nil
        setSnapshot(entries: [], passkeys: [], savedFolders: [])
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
            scheduleSyncAfterMutation()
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
            scheduleSyncAfterMutation()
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
            scheduleSyncAfterMutation()
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func moveEntry(id: String, toFolder folder: String) {
        guard let handle else { return }
        let targetNorm = Self.normalizeFolderPath(folder)
        if let entry = entries.first(where: { $0.id == id }) {
            let currentNorm = Self.normalizeFolderPath(entry.folder)
            guard currentNorm.caseInsensitiveCompare(targetNorm) != .orderedSame else { return }
        }
        do {
            let updated = try handle.moveEntryToFolder(id: id, folder: targetNorm)
            if !targetNorm.isEmpty {
                expandFolder(targetNorm)
            }
            reloadEntries(selectID: updated.id)
            showToast(targetNorm.isEmpty ? "Removed from folder" : "Moved to \(targetNorm)")
            scheduleSyncAfterMutation()
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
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
            scheduleSyncAfterMutation()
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
            scheduleSyncAfterMutation()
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
            scheduleSyncAfterMutation()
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
            scheduleSyncAfterMutation()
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
            scheduleSyncAfterMutation()
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func copyUsername(_ username: String) {
        guard !username.isEmpty else { return }
        SecureClipboard.shared.copy(username, sensitive: false)
        showToast("Username copied")
    }

    func copyPassword(entryID: String) {
        guard let handle else { return }
        do {
            let secret = try handle.getEntrySecret(id: entryID)
            let s = AppSettings.shared
            let clearSec = s.secureCopyEnabled ? TimeInterval(s.clipboardClearSeconds) : 0
            SecureClipboard.shared.copy(secret.password, sensitive: s.secureCopyEnabled, clearAfter: clearSec)
            if s.secureCopyEnabled && s.clipboardClearSeconds > 0 {
                showToast("Password copied (clears in \(s.clipboardClearSeconds)s)")
            } else {
                showToast("Password copied")
            }
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast("Failed to copy password")
        }
    }

    func copyTotp(entryID: String) {
        guard let handle else { return }
        do {
            let totp = try handle.getEntryTotp(id: entryID)
            let s = AppSettings.shared
            let clearSec = s.secureCopyEnabled ? TimeInterval(s.clipboardClearSeconds) : 0
            SecureClipboard.shared.copy(totp.code, sensitive: s.secureCopyEnabled, clearAfter: clearSec)
            showToast("2FA code copied")
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast("Invalid 2FA secret")
        }
    }

    func liveTotp(for entryID: String) -> Result<TotpCode, Error> {
        guard let handle else {
            return .failure(PassError.Locked(message: "Vault is locked"))
        }
        do {
            return .success(try handle.getEntryTotp(id: entryID))
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
            return .failure(PassError.Locked(message: "Vault is locked"))
        } catch {
            return .failure(error)
        }
    }

    func credentialsShareText(entryID: String) -> String? {
        guard let handle else { return nil }
        do {
            let summary = try handle.getEntrySummary(id: entryID)
            let secret = try handle.getEntrySecret(id: entryID)
            var lines: [String] = []
            if summary.website.isEmpty {
                lines.append(summary.title)
            } else {
                lines.append("\(summary.title) (\(summary.website))")
            }
            if !secret.username.isEmpty {
                lines.append("Username: \(secret.username)")
            }
            if !secret.password.isEmpty {
                lines.append("Password: \(secret.password)")
            }
            return lines.joined(separator: "\n")
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
            return nil
        } catch {
            showToast("Failed to prepare credentials")
            return nil
        }
    }

    func copyAllCredentials(entryID: String) {
        guard let snippet = credentialsShareText(entryID: entryID) else { return }
        let s = AppSettings.shared
        let clearSec = s.secureCopyEnabled ? TimeInterval(s.clipboardClearSeconds) : 0
        SecureClipboard.shared.copy(snippet, sensitive: s.secureCopyEnabled, clearAfter: clearSec)
        if s.secureCopyEnabled && s.clipboardClearSeconds > 0 {
            showToast("Credentials copied (clears in \(s.clipboardClearSeconds)s)")
        } else {
            showToast("Credentials copied")
        }
    }

    func findMatchingEntry(username: String, password: String, excludingID: String? = nil) -> EntrySummary? {
        guard let handle, !password.isEmpty else { return nil }
        do {
            return try handle.findEntryByCredentials(
                username: username,
                password: password,
                excludingId: excludingID
            )
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
            return nil
        } catch {
            return nil
        }
    }

    func addWebsites(_ urls: [String], to entry: EntrySummary) {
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
            scheduleSyncAfterMutation()
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func openWebsite(_ entry: EntrySummary) {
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
        do {
            let list = try handle.listEntrySummaries(query: "")
            let pks = try handle.listPasskeys()
            let flds = try handle.listFolders()
            setSnapshot(entries: list, passkeys: pks, savedFolders: flds)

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
            refreshSelectedEntryDetail()
            // TODO(apple-dev-paid): Re-enable AutoFillSync.sync(entries: list) once PassAutoFill.appex is signed and embedded.
        } catch PassError.Locked {
            lock(bumpGlobalEpoch: false)
        } catch {
            selectedEntryDetail = nil
        }
    }

    /// Reads an import file strictly bounded before materializing a Swift String.
    private static func readBoundedUTF8File(at url: URL, maxBytes: Int) throws -> String {
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard values.isSymbolicLink != true, values.isRegularFile == true else {
            throw NSError(
                domain: "dev.mxwq.pass.import",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Import path must be a regular file (symlinks rejected)."]
            )
        }
        if let fileSize = values.fileSize, fileSize > maxBytes {
            throw NSError(
                domain: "dev.mxwq.pass.import",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Import file exceeds maximum allowed size (16 MiB)."]
            )
        }
        let fh = try FileHandle(forReadingFrom: url)
        defer { try? fh.close() }
        var data = try fh.read(upToCount: maxBytes + 1) ?? Data()
        defer { KeychainService.zeroize(&data) }
        guard data.count <= maxBytes else {
            throw NSError(
                domain: "dev.mxwq.pass.import",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Import file exceeds maximum allowed size (16 MiB)."]
            )
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw NSError(
                domain: "dev.mxwq.pass.import",
                code: 3,
                userInfo: [NSLocalizedDescriptionKey: "Import file is not valid UTF-8 text."]
            )
        }
        return text
    }

    private static func dateStamp() -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: Date())
    }
}
