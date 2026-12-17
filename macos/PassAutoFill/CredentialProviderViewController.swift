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
            onSelect: { [weak self] entry in
                let cred = ASPasswordCredential(user: entry.username, password: entry.password)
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
    let onSelect: (VaultEntry) -> Void
    let onCancel: () -> Void

    @State private var entries: [VaultEntry] = []
    @State private var isUnlocked = false
    @State private var isBusy = false
    @State private var hasBiometricKey = false
    @State private var masterPassword = ""
    @State private var errorMessage: String?
    @State private var query = ""
    @State private var authTask: Task<Void, Never>?

    private var filtered: [VaultEntry] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let base = entries.sorted { lhs, rhs in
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
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Pass AutoFill")
                    .font(.system(size: 13, weight: .semibold))
                Spacer()
                Button("Cancel", action: onCancel)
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

                List(filtered, id: \.id) { entry in
                    Button {
                        onSelect(entry)
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(entry.title).font(.system(size: 13, weight: .medium))
                                Text(entry.username).font(.system(size: 11)).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if matchesDomain(entry) {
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
            authTask?.cancel()
            masterPassword = ""
            entries = []
        }
    }

    private func matchesDomain(_ entry: VaultEntry) -> Bool {
        guard let entryHost = CredentialProviderViewController.extractHost(from: entry.website),
              entryHost.contains(".") || entryHost == "localhost" else {
            return false
        }
        return requestedDomains.contains { reqHost in
            reqHost == entryHost
                || reqHost.hasSuffix(".\(entryHost)")
                || (reqHost.contains(".") && entryHost.hasSuffix(".\(reqHost)"))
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
                let keyData = try await KeychainService.shared.loadBiometricKey(reason: "AutoFill from Pass Vault")
                guard !Task.isCancelled else { return }
                let list = try await Task.detached(priority: .userInitiated) {
                    let handle = try VaultHandle.openWithKey(path: path, rawKey: keyData)
                    let items = try handle.listEntries()
                    handle.lock()
                    return items
                }.value
                guard !Task.isCancelled else { return }
                await MainActor.run {
                    isBusy = false
                    finishUnlock(list: list)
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
                let list = try await Task.detached(priority: .userInitiated) {
                    let handle = try VaultHandle.openWithPassword(path: path, masterPassword: pw)
                    let items = try handle.listEntries()
                    handle.lock()
                    return items
                }.value
                guard !Task.isCancelled else { return }
                await MainActor.run {
                    isBusy = false
                    finishUnlock(list: list)
                }
            } catch {
                await MainActor.run {
                    isBusy = false
                    errorMessage = "Invalid master password"
                }
            }
        }
    }

    private func finishUnlock(list: [VaultEntry]) {
        if let requestedRecordID,
           let exact = list.first(where: { $0.id == requestedRecordID }),
           matchesDomain(exact) {
            onSelect(exact)
            return
        }
        entries = list
        isUnlocked = true
    }
}
