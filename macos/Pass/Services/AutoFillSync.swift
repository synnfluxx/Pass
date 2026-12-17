import AuthenticationServices
import Foundation

enum AutoFillSync {
    private struct CredentialMetadata: Sendable {
        let id: String
        let username: String
        let domain: String
    }

    private static let syncQueue = DispatchQueue(label: "dev.mxwq.pass.autofill-sync")

    static func sync(entries: [VaultEntry]) {
        // Strip passwords/TOTP secrets synchronously before crossing async boundary.
        let metadata: [CredentialMetadata] = entries.compactMap { entry in
            let domain = normalizedDomain(from: entry.website)
            guard !domain.isEmpty, !entry.username.isEmpty else { return nil }
            return CredentialMetadata(id: entry.id, username: entry.username, domain: domain)
        }

        syncQueue.async {
            let store = ASCredentialIdentityStore.shared
            let sem = DispatchSemaphore(value: 0)
            store.getState { state in
                guard state.isEnabled else {
                    sem.signal()
                    return
                }
                let identities = metadata.map { item in
                    let serviceID = ASCredentialServiceIdentifier(identifier: item.domain, type: .domain)
                    return ASPasswordCredentialIdentity(
                        serviceIdentifier: serviceID,
                        user: item.username,
                        recordIdentifier: item.id
                    )
                }
                store.replaceCredentialIdentities(with: identities) { _, _ in
                    sem.signal()
                }
            }
            sem.wait()
        }
    }

    static func clearAll() {
        syncQueue.async {
            let store = ASCredentialIdentityStore.shared
            let sem = DispatchSemaphore(value: 0)
            store.getState { state in
                guard state.isEnabled else {
                    sem.signal()
                    return
                }
                store.removeAllCredentialIdentities { _, _ in
                    sem.signal()
                }
            }
            sem.wait()
        }
    }

    static func normalizedDomain(from raw: String) -> String {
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
}
