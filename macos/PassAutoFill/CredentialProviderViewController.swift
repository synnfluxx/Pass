import AppKit
import AuthenticationServices
import SwiftUI

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var requestedDomains: [String] = []
    private var requestedRecordID: String?

    override func loadView() {
        self.view = NSView(frame: NSRect(x: 0, y: 0, width: 380, height: 340))
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        requestedDomains = serviceIdentifiers.compactMap { Self.extractHost(from: $0.identifier) }
        requestedRecordID = nil
        mountUI()
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        let error = NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.userInteractionRequired.rawValue
        )
        extensionContext.cancelRequest(withError: error)
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        if let host = Self.extractHost(from: credentialIdentity.serviceIdentifier.identifier) {
            requestedDomains = [host]
        } else {
            requestedDomains = []
        }
        requestedRecordID = credentialIdentity.recordIdentifier
        mountUI()
    }

    private func mountUI() {
        let rootView = AutoFillExtensionView(
            requestedDomains: requestedDomains,
            requestedRecordID: requestedRecordID,
            onSelect: { [weak self] secret in
                let cred = ASPasswordCredential(user: secret.username, password: secret.password)
                self?.extensionContext.completeRequest(withSelectedCredential: cred, completionHandler: nil)
            },
            onCancel: { [weak self] in
                let error = NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.userCanceled.rawValue
                )
                self?.extensionContext.cancelRequest(withError: error)
            }
        )

        // Properly detach prior child view controllers to avoid retaining old decrypted entries.
        children.forEach { $0.removeFromParent() }
        view.subviews.forEach { $0.removeFromSuperview() }

        let hosting = NSHostingController(rootView: rootView)
        addChild(hosting)
        hosting.view.frame = view.bounds
        hosting.view.autoresizingMask = [.width, .height]
        view.addSubview(hosting.view)
    }

    static func extractHost(from raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let host = URLComponents(string: candidate)?.host?.lowercased(), !host.isEmpty else {
            return nil
        }
        return host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
    }
}

private struct AutoFillExtensionView: View {
    let requestedDomains: [String]
    let requestedRecordID: String?
    let onSelect: (EntrySecret) -> Void
    let onCancel: () -> Void

    @State private var handle: VaultHandle?
    @State private var summaries: [EntrySummary] = []
    @State private var isUnlocked = false
    @State private var isBusy = false
    @State private var hasBiometricKey = false
    @State private var masterPassword = ""
    @State private var errorMessage: String?
    @State private var query = ""
    @State private var authTask: Task<Void, Never>?

    private var filtered: [EntrySummary] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let base = summaries.sorted { lhs, rhs in
            let lMatch = matchesDomain(lhs)
            let rMatch = matchesDomain(rhs)
            if lMatch != rMatch { return lMatch }
            return lhs.title.lowercased() < rhs.title.lowercased()
        }
        guard !q.isEmpty else { return base }
        return base.filter {
            $0.title.lowercased().contains(q)
                || $0.username.lowercased().contains(q)
                || $0.website.lowercased().contains(q)
                || $0.extraWebsites.contains { $0.lowercased().contains(q) }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Pass AutoFill")
                    .font(.system(size: 13, weight: .semibold))
                Spacer()
                Button("Cancel") {
                    clearSession()
                    onCancel()
                }
                .buttonStyle(.plain)
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)

            Divider()

            if isUnlocked {
                TextField("Search vault...", text: $query)
                    .textFieldStyle(.plain)
                    .padding(10)

                List(filtered, id: \.id) { summary in
                    Button {
                        provideOneShotSecret(for: summary.id)
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(summary.title).font(.system(size: 13, weight: .medium))
                                Text(summary.username).font(.system(size: 11)).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if matchesDomain(summary) {
                                Text("Match")
                                    .font(.system(size: 10, weight: .medium))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.secondary.opacity(0.2))
                                    .clipShape(Capsule())
                            }
                        }
                    }
                    .buttonStyle(.plain)
                }
            } else {
                VStack(spacing: 12) {
                    Spacer()
                    SecureField("Master password", text: $masterPassword)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 240)
                        .onSubmit { unlockWithPassword() }

                    if let errorMessage {
                        Text(errorMessage)
                            .font(.system(size: 11))
                            .foregroundStyle(.red)
                    }

                    HStack(spacing: 8) {
                        Button(isBusy ? "Unlocking…" : "Unlock", action: unlockWithPassword)
                            .keyboardShortcut(.defaultAction)
                            .disabled(isBusy)

                        if hasBiometricKey {
                            Button("Touch ID", action: unlockWithTouchID)
                                .disabled(isBusy)
                        }
                    }
                    Spacer()
                }
                .padding()
            }
        }
        .onAppear {
            hasBiometricKey = KeychainService.shared.hasStoredBiometricKey
            if hasBiometricKey {
                unlockWithTouchID()
            }
        }
        .onDisappear {
            clearSession()
        }
    }

    private func clearSession() {
        authTask?.cancel()
        authTask = nil
        masterPassword = ""
        summaries = []
        handle?.lock()
        handle = nil
        isUnlocked = false
    }

    private func matchesDomain(_ summary: EntrySummary) -> Bool {
        let allSites = [summary.website] + summary.extraWebsites
        return allSites.contains { site in
            guard let entryHost = CredentialProviderViewController.extractHost(from: site),
                  entryHost.contains(".") || entryHost == "localhost" else {
                return false
            }
            return requestedDomains.contains { reqHost in
                reqHost == entryHost
                    || reqHost.hasSuffix(".\(entryHost)")
                    || (reqHost.contains(".") && entryHost.hasSuffix(".\(reqHost)"))
            }
        }
    }

    private func provideOneShotSecret(for entryID: String) {
        guard let handle else {
            errorMessage = "Vault is locked"
            isUnlocked = false
            return
        }
        do {
            let secret = try handle.getEntrySecret(id: entryID)
            clearSession()
            onSelect(secret)
        } catch PassError.Locked {
            clearSession()
            errorMessage = "Vault is locked"
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func unlockWithTouchID() {
        guard !isBusy else { return }
        isBusy = true
        errorMessage = nil
        let path = VaultConfig.vaultPath

        authTask?.cancel()
        authTask = Task {
            do {
                let result = try await Task.detached(priority: .userInitiated) {
                    var keyData = try await KeychainService.shared.loadBiometricKey(reason: "AutoFill from Pass Vault")
                    defer { KeychainService.zeroize(&keyData) }
                    let opened = try VaultHandle.openWithKey(path: path, rawKey: keyData)
                    let items = try opened.listEntrySummaries(query: "")
                    return (opened, items)
                }.value
                guard !Task.isCancelled else {
                    result.0.lock()
                    return
                }
                await MainActor.run {
                    isBusy = false
                    finishUnlock(openedHandle: result.0, allSummaries: result.1)
                }
            } catch KeychainError.canceled {
                await MainActor.run { isBusy = false }
            } catch {
                await MainActor.run {
                    isBusy = false
                    errorMessage = error.localizedDescription
                }
            }
        }
    }

    private func unlockWithPassword() {
        guard !isBusy, !masterPassword.isEmpty else { return }
        isBusy = true
        errorMessage = nil
        let pw = masterPassword
        masterPassword = ""
        let path = VaultConfig.vaultPath

        authTask?.cancel()
        authTask = Task {
            do {
                let result = try await Task.detached(priority: .userInitiated) {
                    let opened = try VaultHandle.openWithPassword(path: path, masterPassword: pw)
                    let items = try opened.listEntrySummaries(query: "")
                    return (opened, items)
                }.value
                guard !Task.isCancelled else {
                    result.0.lock()
                    return
                }
                await MainActor.run {
                    isBusy = false
                    finishUnlock(openedHandle: result.0, allSummaries: result.1)
                }
            } catch {
                await MainActor.run {
                    isBusy = false
                    errorMessage = "Invalid master password"
                }
            }
        }
    }

    private func finishUnlock(openedHandle: VaultHandle, allSummaries: [EntrySummary]) {
        // Restrict AutoFill list strictly to domain-matching summaries when domains were requested.
        let scoped = requestedDomains.isEmpty
            ? allSummaries
            : allSummaries.filter { matchesDomain($0) }
        let displayList = scoped.isEmpty ? allSummaries : scoped

        handle?.lock()
        handle = openedHandle

        if let requestedRecordID,
           let exact = displayList.first(where: { $0.id == requestedRecordID }),
           matchesDomain(exact) {
            provideOneShotSecret(for: exact.id)
            return
        }
        summaries = displayList
        isUnlocked = true
    }
}
