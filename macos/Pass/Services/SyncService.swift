import Foundation

struct PendingPasswordRotation: Sendable {
    let remoteBytes: Data
    let serverETag: String
    let serverKeyEpoch: UInt64
}

enum SyncOutcome: Sendable {
    case synced(pulled: UInt32, pushed: Bool, etag: String)
    case upToDate
    case needsNewMasterPassword(PendingPasswordRotation)
    case unauthorized
    case vaultLocked
    case failed(String)
}

enum SyncClientError: LocalizedError {
    case invalidURL(String)
    case unauthorized
    case vaultNotFoundOnServer
    case invalidServerResponse(String)
    case payloadTooLarge
    case rateLimited
    case serverError(Int)
    case network(String)

    var errorDescription: String? {
        switch self {
        case .invalidURL(let msg): return msg
        case .unauthorized: return "Sync token was rejected or revoked."
        case .vaultNotFoundOnServer: return "No vault has been uploaded to this server yet."
        case .invalidServerResponse(let msg): return "Invalid server response: \(msg)"
        case .payloadTooLarge: return "Vault exceeds the 16 MiB server limit."
        case .rateLimited: return "Too many sync requests. Try again shortly."
        case .serverError(let code): return "Sync server returned HTTP \(code)."
        case .network(let msg): return msg
        }
    }
}

/// HTTPS-only sync client for the zero-knowledge Pass sync server.
/// Never performs cryptography or merge logic in Swift — delegates all crypto/merge to Rust `pass_core`.
final class SyncService: @unchecked Sendable {
    static let shared = SyncService()

    private static let maxAttempts = 5
    private static let maxVaultBytes = 16 * 1024 * 1024
    private static let keyEpochHeader = "X-Key-Epoch"

    private let session: URLSession

    private init() {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        cfg.timeoutIntervalForRequest = 20
        cfg.timeoutIntervalForResource = 60
        cfg.waitsForConnectivity = false
        self.session = URLSession(configuration: cfg)
    }

    static func validateEndpoint(baseURLString: String) throws -> URL {
        let trimmed = baseURLString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw SyncClientError.invalidURL("Sync server URL is empty.")
        }
        guard var components = URLComponents(string: trimmed),
              components.scheme?.lowercased() == "https",
              let host = components.host,
              !host.isEmpty else {
            throw SyncClientError.invalidURL("Sync server URL must use HTTPS.")
        }
        while components.path.hasSuffix("/") {
            components.path.removeLast()
        }
        components.path += "/v1/vault"
        components.query = nil
        components.fragment = nil
        guard let url = components.url else {
            throw SyncClientError.invalidURL("Invalid sync server URL.")
        }
        return url
    }

    func downloadInitialVault(baseURLString: String, token: String) async throws -> (data: Data, etag: String, keyEpoch: UInt64) {
        let url = try Self.validateEndpoint(baseURLString: baseURLString)
        let res = try await performGet(url: url, token: token, ifNoneMatch: nil)
        switch res {
        case .ok(let data, let etag, let epoch):
            return (data, etag, epoch)
        case .notFound:
            throw SyncClientError.vaultNotFoundOnServer
        case .notModified:
            throw SyncClientError.invalidServerResponse("Unexpected 304 on initial download")
        case .unauthorized:
            throw SyncClientError.unauthorized
        }
    }

    /// Runs the full sync loop: GET -> merge_remote -> PUT (only if local_ahead) with If-Match,
    /// retrying up to 5 times on 412 Precondition Failed.
    func sync(
        handle: VaultHandle,
        baseURLString: String,
        token: String,
        cachedETag: String?,
        localDirty: Bool
    ) async -> SyncOutcome {
        let endpoint: URL
        do {
            endpoint = try Self.validateEndpoint(baseURLString: baseURLString)
        } catch {
            return .failed(error.localizedDescription)
        }

        var totalPulled: UInt32 = 0
        var didPush = false
        var allowConditionalGet = !localDirty

        for _ in 0..<Self.maxAttempts {
            let localEpoch: UInt64
            do {
                localEpoch = try handle.getKeyEpoch()
            } catch PassError.Locked {
                return .vaultLocked
            } catch {
                return .failed(error.localizedDescription)
            }

            let getRes: GetResult
            do {
                getRes = try await performGet(
                    url: endpoint,
                    token: token,
                    ifNoneMatch: allowConditionalGet ? cachedETag : nil
                )
            } catch {
                return .failed(error.localizedDescription)
            }
            allowConditionalGet = false

            switch getRes {
            case .unauthorized:
                return .unauthorized

            case .notModified(let etag, let serverEpoch):
                if serverEpoch > localEpoch {
                    // Server rotated master password; loop once more without If-None-Match to fetch blob.
                    continue
                }
                if serverEpoch < localEpoch {
                    // Local password rotated while server still has older epoch; push new encrypted vault.
                    let putRes = await pushVault(
                        handle: handle,
                        endpoint: endpoint,
                        token: token,
                        ifMatch: etag,
                        ifNoneMatchStar: false
                    )
                    switch putRes {
                    case .uploaded(let newETag):
                        return .synced(pulled: totalPulled, pushed: true, etag: newETag)
                    case .retry:
                        continue
                    case .unauthorized:
                        return .unauthorized
                    case .vaultLocked:
                        return .vaultLocked
                    case .failed(let msg):
                        return .failed(msg)
                    }
                }
                return .upToDate

            case .notFound:
                // Initial upload to an empty server using If-None-Match: *
                let putRes = await pushVault(
                    handle: handle,
                    endpoint: endpoint,
                    token: token,
                    ifMatch: nil,
                    ifNoneMatchStar: true
                )
                switch putRes {
                case .uploaded(let newETag):
                    return .synced(pulled: totalPulled, pushed: true, etag: newETag)
                case .retry:
                    continue
                case .unauthorized:
                    return .unauthorized
                case .vaultLocked:
                    return .vaultLocked
                case .failed(let msg):
                    return .failed(msg)
                }

            case .ok(let remoteBytes, let serverETag, let serverEpoch):
                if serverEpoch > localEpoch {
                    // Never upload with an older master key; prompt user for the new password.
                    return .needsNewMasterPassword(
                        PendingPasswordRotation(
                            remoteBytes: remoteBytes,
                            serverETag: serverETag,
                            serverKeyEpoch: serverEpoch
                        )
                    )
                }

                if serverEpoch < localEpoch {
                    // Local master password is newer than the server blob; attempt to push our newer epoch.
                    let putRes = await pushVault(
                        handle: handle,
                        endpoint: endpoint,
                        token: token,
                        ifMatch: serverETag,
                        ifNoneMatchStar: false
                    )
                    switch putRes {
                    case .uploaded(let newETag):
                        return .synced(pulled: totalPulled, pushed: true, etag: newETag)
                    case .retry:
                        continue
                    case .unauthorized:
                        return .unauthorized
                    case .vaultLocked:
                        return .vaultLocked
                    case .failed(let msg):
                        return .failed(msg)
                    }
                }

                // serverEpoch == localEpoch: merge remote blob inside Rust core.
                let mergeResult: MergeRemoteResult
                do {
                    mergeResult = try handle.mergeRemote(remoteBytes: remoteBytes)
                } catch PassError.Locked {
                    return .vaultLocked
                } catch PassError.InvalidPassword {
                    return .failed("Remote vault could not be decrypted (corrupted data or master password mismatch).")
                } catch PassError.VaultMismatch {
                    return .failed("Remote server holds a different vault and cannot be merged.")
                } catch {
                    return .failed(error.localizedDescription)
                }

                totalPulled &+= mergeResult.pulled

                if !mergeResult.localAhead {
                    return .synced(pulled: totalPulled, pushed: didPush, etag: serverETag)
                }

                let putRes = await pushVault(
                    handle: handle,
                    endpoint: endpoint,
                    token: token,
                    ifMatch: serverETag,
                    ifNoneMatchStar: false
                )
                switch putRes {
                case .uploaded(let newETag):
                    didPush = true
                    return .synced(pulled: totalPulled, pushed: true, etag: newETag)
                case .retry:
                    continue
                case .unauthorized:
                    return .unauthorized
                case .vaultLocked:
                    return .vaultLocked
                case .failed(let msg):
                    return .failed(msg)
                }
            }
        }

        return .failed("Sync conflict persisted after \(Self.maxAttempts) attempts. Try again.")
    }

    /// Adopts the rotated master password from the server without losing local offline edits,
    /// then pushes merged state if `local_ahead` is true.
    func completePasswordRotation(
        handle: VaultHandle,
        baseURLString: String,
        token: String,
        pending: PendingPasswordRotation,
        newPassword: String
    ) async -> Result<SyncOutcome, Error> {
        let endpoint: URL
        do {
            endpoint = try Self.validateEndpoint(baseURLString: baseURLString)
        } catch {
            return .failure(error)
        }

        let mergeRes: MergeRemoteResult
        do {
            mergeRes = try handle.mergeRemoteWithNewPassword(
                remoteBytes: pending.remoteBytes,
                newPassword: newPassword
            )
        } catch {
            return .failure(error)
        }

        if !mergeRes.localAhead {
            return .success(.synced(pulled: mergeRes.pulled, pushed: false, etag: pending.serverETag))
        }

        let putRes = await pushVault(
            handle: handle,
            endpoint: endpoint,
            token: token,
            ifMatch: pending.serverETag,
            ifNoneMatchStar: false
        )
        switch putRes {
        case .uploaded(let newETag):
            return .success(.synced(pulled: mergeRes.pulled, pushed: true, etag: newETag))
        case .retry:
            // Local vault is now on the new key; finish with the normal sync loop.
            let followUp = await sync(
                handle: handle,
                baseURLString: baseURLString,
                token: token,
                cachedETag: nil,
                localDirty: true
            )
            return .success(followUp)
        case .unauthorized:
            return .success(.unauthorized)
        case .vaultLocked:
            return .success(.vaultLocked)
        case .failed(let msg):
            return .success(.failed(msg))
        }
    }

    // MARK: - HTTP primitives

    private enum GetResult {
        case ok(Data, etag: String, keyEpoch: UInt64)
        case notModified(etag: String, keyEpoch: UInt64)
        case notFound
        case unauthorized
    }

    private enum PutResult {
        case uploaded(etag: String)
        case retry
        case unauthorized
        case vaultLocked
        case failed(String)
    }

    private func performGet(url: URL, token: String, ifNoneMatch: String?) async throws -> GetResult {
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        if let ifNoneMatch, !ifNoneMatch.isEmpty {
            req.setValue(ifNoneMatch, forHTTPHeaderField: "If-None-Match")
        }

        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await session.data(for: req)
        } catch {
            throw SyncClientError.network("Network error: \(error.localizedDescription)")
        }

        guard let http = response as? HTTPURLResponse else {
            throw SyncClientError.invalidServerResponse("Non-HTTP response")
        }

        switch http.statusCode {
        case 200:
            guard data.count <= Self.maxVaultBytes else {
                throw SyncClientError.payloadTooLarge
            }
            guard let etag = http.value(forHTTPHeaderField: "ETag"), !etag.isEmpty,
                  let epochRaw = http.value(forHTTPHeaderField: Self.keyEpochHeader),
                  let epoch = UInt64(epochRaw.trimmingCharacters(in: .whitespaces)) else {
                throw SyncClientError.invalidServerResponse("Missing ETag or X-Key-Epoch")
            }
            return .ok(data, etag: etag, keyEpoch: epoch)
        case 304:
            guard let etag = http.value(forHTTPHeaderField: "ETag"), !etag.isEmpty,
                  let epochRaw = http.value(forHTTPHeaderField: Self.keyEpochHeader),
                  let epoch = UInt64(epochRaw.trimmingCharacters(in: .whitespaces)) else {
                throw SyncClientError.invalidServerResponse("Missing ETag or X-Key-Epoch on 304")
            }
            return .notModified(etag: etag, keyEpoch: epoch)
        case 401:
            return .unauthorized
        case 404:
            return .notFound
        case 429:
            throw SyncClientError.rateLimited
        default:
            throw SyncClientError.serverError(http.statusCode)
        }
    }

    private func pushVault(
        handle: VaultHandle,
        endpoint: URL,
        token: String,
        ifMatch: String?,
        ifNoneMatchStar: Bool
    ) async -> PutResult {
        let encrypted: Data
        let keyEpoch: UInt64
        do {
            encrypted = try handle.exportEncryptedBytes()
            keyEpoch = try handle.getKeyEpoch()
        } catch PassError.Locked {
            return .vaultLocked
        } catch {
            return .failed(error.localizedDescription)
        }

        guard encrypted.count <= Self.maxVaultBytes else {
            return .failed(SyncClientError.payloadTooLarge.localizedDescription)
        }

        var req = URLRequest(url: endpoint)
        req.httpMethod = "PUT"
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        req.setValue(String(keyEpoch), forHTTPHeaderField: Self.keyEpochHeader)
        if ifNoneMatchStar {
            req.setValue("*", forHTTPHeaderField: "If-None-Match")
        } else if let ifMatch {
            req.setValue(ifMatch, forHTTPHeaderField: "If-Match")
        }

        let response: URLResponse
        do {
            (_, response) = try await session.upload(for: req, from: encrypted)
        } catch {
            return .failed("Network error: \(error.localizedDescription)")
        }

        guard let http = response as? HTTPURLResponse else {
            return .failed("Invalid server response.")
        }

        switch http.statusCode {
        case 200, 201:
            guard let newETag = http.value(forHTTPHeaderField: "ETag"), !newETag.isEmpty else {
                return .failed("Server omitted ETag on PUT response.")
            }
            return .uploaded(etag: newETag)
        case 401:
            return .unauthorized
        case 409, 412:
            return .retry
        case 413:
            return .failed(SyncClientError.payloadTooLarge.localizedDescription)
        case 429:
            return .failed(SyncClientError.rateLimited.localizedDescription)
        default:
            return .failed("Sync server returned HTTP \(http.statusCode).")
        }
    }
}
