package dev.mxwq.pass.data

import android.content.Context
import dev.mxwq.pass.security.KeystoreVaultCrypto
import dev.mxwq.pass.security.SecureClipboard
import dev.mxwq.pass.sync.BridgeError
import dev.mxwq.pass.sync.BridgeMergeResult
import dev.mxwq.pass.sync.PendingPasswordRotation
import dev.mxwq.pass.sync.SyncClient
import dev.mxwq.pass.sync.SyncOutcome
import dev.mxwq.pass.sync.VaultSyncBridge
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.pass_core.EntryDraft
import uniffi.pass_core.EntrySecret
import uniffi.pass_core.EntrySummary
import uniffi.pass_core.PassException
import uniffi.pass_core.PasswordOptions
import uniffi.pass_core.PasswordStrength
import uniffi.pass_core.TotpCode
import uniffi.pass_core.VaultEntry
import uniffi.pass_core.VaultHandle
import uniffi.pass_core.evaluatePasswordStrength
import uniffi.pass_core.generateSecurePassword
import uniffi.pass_core.validateMasterPasswordStrength
import uniffi.pass_core.vaultExists
import java.util.Arrays
import javax.crypto.Cipher

data class VaultUiState(
    val hasExistingVault: Boolean = false,
    val isUnlocked: Boolean = false,
    val isBusy: Boolean = false,
    val entries: List<EntrySummary> = emptyList(),
    val folders: List<String> = emptyList(),
    val collapsedFolders: Set<String> = emptySet(),
    val biometryEnabled: Boolean = false,
    val isSyncConfigured: Boolean = false,
    val syncServerUrl: String = "",
    val isSyncing: Boolean = false,
    val syncLastSyncedAtMs: Long = 0L,
    val syncError: String? = null,
    val syncUnauthorized: Boolean = false,
    val syncNeedsNewPassword: PendingPasswordRotation? = null,
    val autoLockMinutes: Int = 5,
    val clipboardClearSeconds: Int = 30,
    val errorMessage: String? = null,
    val toastMessage: String? = null
)

class VaultRepository(context: Context) {
    val prefs = AppPreferences(context)
    val keystore = KeystoreVaultCrypto(context)
    val clipboard = SecureClipboard(context)
    val syncClient = SyncClient()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    @Volatile private var handle: VaultHandle? = null
    private var syncJob: Job? = null
    private var debounceSyncJob: Job? = null
    private var backgroundLockJob: Job? = null
    private var toastJob: Job? = null
    private var localDirty = false
    private var pendingResync = false
    @Volatile private var lockEpoch = 0L
    internal val sessionEpoch get() = lockEpoch

    internal fun systemVault(): VaultHandle? = handle?.takeIf { state.value.isUnlocked }

    internal fun systemVaultChanged() {
        scope.launch {
            runCatching { reloadSnapshot() }
            scheduleDebouncedSync()
        }
    }

    // Keep an existing session intact while verifying a single Android request.
    internal suspend fun verifySystemRequest(
        cipher: Cipher?,
        password: String?,
        stillValid: () -> Boolean
    ): Boolean {
        var candidate: VaultHandle? = null
        try {
            withContext(Dispatchers.IO) {
                candidate = if (cipher != null) {
                    val key = keystore.decryptVaultKey(cipher)
                    try {
                        VaultHandle.openWithKey(prefs.vaultPath, key)
                    } finally {
                        key.fill(0)
                    }
                } else {
                    VaultHandle.openWithPassword(prefs.vaultPath, requireNotNull(password))
                }
            }
            if (!stillValid()) return false
            val verified = candidate ?: return false
            val active = systemVault()
            if (active != null) {
                return active.getVaultId() == verified.getVaultId() &&
                    active.getKeyEpoch() == verified.getKeyEpoch()
            }
            onOpened(verified)
            candidate = null
            return true
        } finally {
            candidate?.lock()
        }
    }

    private val _state = MutableStateFlow(VaultUiState())
    val state: StateFlow<VaultUiState> = _state.asStateFlow()

    init {
        refreshStatus()
    }

    fun refreshStatus() {
        val exists = vaultExists(prefs.vaultPath)
        val syncUrl = prefs.syncServerUrl
        val syncConfigured = syncUrl.isNotEmpty() && keystore.hasSyncToken()
        _state.update {
            it.copy(
                hasExistingVault = exists,
                biometryEnabled = keystore.hasBiometricVaultKey(),
                isSyncConfigured = syncConfigured,
                syncServerUrl = syncUrl,
                syncLastSyncedAtMs = prefs.syncLastSyncedAtEpochMs,
                autoLockMinutes = prefs.autoLockMinutes,
                clipboardClearSeconds = prefs.clipboardClearSeconds,
                collapsedFolders = prefs.collapsedFolders
            )
        }
    }

    fun toggleFolderCollapsed(folderPath: String) {
        val key = folderPath.trim().lowercase()
        if (key.isEmpty()) return
        val next = prefs.collapsedFolders.toMutableSet()
        if (!next.add(key)) {
            next.remove(key)
        }
        prefs.collapsedFolders = next
        _state.update { it.copy(collapsedFolders = next) }
    }

    fun clearError() {
        _state.update { it.copy(errorMessage = null) }
    }

    fun showToast(message: String) {
        toastJob?.cancel()
        _state.update { it.copy(toastMessage = message) }
        toastJob = scope.launch {
            delay(2600)
            _state.update { it.copy(toastMessage = null) }
        }
    }

    fun onAppBackgrounded() {
        val mins = prefs.autoLockMinutes
        backgroundLockJob?.cancel()
        if (!_state.value.isUnlocked || mins <= 0) return
        backgroundLockJob = scope.launch {
            delay(mins * 60_000L)
            lock()
        }
    }

    fun onAppForegrounded() {
        backgroundLockJob?.cancel()
        backgroundLockJob = null
        if (_state.value.isUnlocked) {
            syncNow(manual = false)
        }
    }

    // MARK: - Onboarding / Unlock / Lock

    suspend fun createLocalVault(masterPassword: String): Result<Unit> = withContext(Dispatchers.IO) {
        _state.update { it.copy(isBusy = true, errorMessage = null) }
        try {
            validateMasterPasswordStrength(masterPassword)
            val created = VaultHandle.create(prefs.vaultPath, masterPassword)
            onOpened(created)
            Result.success(Unit)
        } catch (e: PassException) {
            val msg = formatPassError(e)
            _state.update { it.copy(isBusy = false, errorMessage = msg) }
            Result.failure(e)
        } catch (e: Exception) {
            _state.update { it.copy(isBusy = false, errorMessage = e.message ?: "Failed to create vault") }
            Result.failure(e)
        }
    }

    /**
     * Connects to the sync server on a new device, downloads the encrypted vault (if present),
     * validates and imports it into `noBackupFilesDir/pass/vault.passvault` via core.
     */
    suspend fun connectAndImportVault(
        serverUrl: String,
        token: String,
        masterPassword: String
    ): Result<Unit> = withContext(Dispatchers.IO) {
        _state.update { it.copy(isBusy = true, errorMessage = null) }
        try {
            val trimmedUrl = serverUrl.trim()
            val trimmedToken = token.trim()
            syncClient.buildVaultEndpoint(trimmedUrl)
            require(trimmedToken.isNotEmpty()) { "Device token cannot be empty." }

            val download = syncClient.downloadInitialVault(trimmedUrl, trimmedToken).getOrThrow()
                ?: throw IllegalStateException("No vault exists on this server yet. Upload from Mac first or create a new local vault.")

            val opened = VaultHandle.importRemoteVault(prefs.vaultPath, download.bytes, masterPassword)
            keystore.saveSyncToken(trimmedToken)
            prefs.syncServerUrl = trimmedUrl
            prefs.syncLastETag = download.etag
            prefs.syncLastSyncedAtEpochMs = System.currentTimeMillis()
            onOpened(opened)
            Result.success(Unit)
        } catch (e: PassException) {
            val msg = formatPassError(e)
            _state.update { it.copy(isBusy = false, errorMessage = msg) }
            Result.failure(e)
        } catch (e: Exception) {
            val msg = e.message ?: "Failed to connect and download vault."
            _state.update { it.copy(isBusy = false, errorMessage = msg) }
            Result.failure(e)
        }
    }

    suspend fun unlockWithPassword(masterPassword: String): Result<Unit> = withContext(Dispatchers.IO) {
        _state.update { it.copy(isBusy = true, errorMessage = null) }
        try {
            val opened = VaultHandle.openWithPassword(prefs.vaultPath, masterPassword)
            onOpened(opened)
            Result.success(Unit)
        } catch (e: PassException) {
            val msg = formatPassError(e)
            _state.update { it.copy(isBusy = false, errorMessage = msg) }
            Result.failure(e)
        } catch (e: Exception) {
            _state.update { it.copy(isBusy = false, errorMessage = e.message ?: "Unlock failed") }
            Result.failure(e)
        }
    }

    suspend fun unlockWithBiometricCipher(cipher: Cipher): Result<Unit> = withContext(Dispatchers.IO) {
        _state.update { it.copy(isBusy = true, errorMessage = null) }
        var rawKey: ByteArray? = null
        try {
            rawKey = keystore.decryptVaultKey(cipher)
            val opened = VaultHandle.openWithKey(prefs.vaultPath, rawKey)
            onOpened(opened)
            Result.success(Unit)
        } catch (e: PassException.InvalidPassword) {
            keystore.clearBiometricVaultKey()
            val msg = "Stored biometric key is outdated. Unlock with your master password."
            _state.update { it.copy(isBusy = false, biometryEnabled = false, errorMessage = msg) }
            Result.failure(e)
        } catch (e: Exception) {
            val msg = "Biometric unlock failed. Unlock with your master password."
            _state.update { it.copy(isBusy = false, errorMessage = msg) }
            Result.failure(e)
        } finally {
            rawKey?.let { Arrays.fill(it, 0) }
        }
    }

    private fun onOpened(opened: VaultHandle) {
        handle?.lock()
        handle = opened
        val entries = opened.listEntrySummaries("")
        val folders = opened.listFolders()
        val syncUrl = prefs.syncServerUrl
        val configured = syncUrl.isNotEmpty() && keystore.hasSyncToken()
        _state.update {
            it.copy(
                hasExistingVault = true,
                isUnlocked = true,
                isBusy = false,
                entries = entries,
                folders = folders,
                biometryEnabled = keystore.hasBiometricVaultKey(),
                isSyncConfigured = configured,
                syncServerUrl = syncUrl,
                syncLastSyncedAtMs = prefs.syncLastSyncedAtEpochMs,
                errorMessage = null
            )
        }
        if (configured) {
            syncNow(manual = false)
        }
    }

    fun lock() {
        lockEpoch += 1
        debounceSyncJob?.cancel()
        debounceSyncJob = null
        syncJob?.cancel()
        syncJob = null
        backgroundLockJob?.cancel()
        backgroundLockJob = null
        localDirty = false
        pendingResync = false
        clipboard.clearIfOwned()
        try {
            handle?.lock()
        } catch (_: Exception) {
        }
        handle = null
        _state.update {
            it.copy(
                isUnlocked = false,
                isBusy = false,
                entries = emptyList(),
                folders = emptyList(),
                isSyncing = false,
                syncNeedsNewPassword = null,
                errorMessage = null
            )
        }
    }

    // MARK: - Biometrics enrollment

    suspend fun enrollBiometrics(masterPassword: String, authenticatedEncryptCipher: Cipher): Result<Unit> =
        withContext(Dispatchers.IO) {
            val h = handle ?: return@withContext Result.failure(BridgeError.Locked())
            var keyBytes: ByteArray? = null
            try {
                keyBytes = h.exportKeyForKeychain(masterPassword)
                keystore.saveEncryptedVaultKey(keyBytes, authenticatedEncryptCipher)
                _state.update { it.copy(biometryEnabled = true) }
                showToast("Biometric unlock enabled")
                Result.success(Unit)
            } catch (e: PassException) {
                Result.failure(Exception(formatPassError(e)))
            } catch (e: Exception) {
                Result.failure(e)
            } finally {
                keyBytes?.let { Arrays.fill(it, 0) }
            }
        }

    fun disableBiometrics() {
        keystore.clearBiometricVaultKey()
        _state.update { it.copy(biometryEnabled = false) }
        showToast("Biometric unlock disabled")
    }

    // MARK: - Vault CRUD

    fun getEntry(id: String): VaultEntry? {
        val h = handle ?: return null
        return try {
            h.getEntry(id)
        } catch (_: PassException.Locked) {
            lock()
            null
        } catch (_: Exception) {
            null
        }
    }

    fun getEntrySecret(id: String): EntrySecret? {
        val h = handle ?: return null
        return try {
            h.getEntrySecret(id)
        } catch (_: PassException.Locked) {
            lock()
            null
        } catch (_: Exception) {
            null
        }
    }

    fun getEntryTotp(id: String): TotpCode? {
        val h = handle ?: return null
        return try {
            h.getEntryTotp(id)
        } catch (_: Exception) {
            null
        }
    }

    fun generatePassword(length: Int = prefs.defaultPasswordLength, symbols: Boolean = prefs.defaultIncludeSymbols): String {
        return generateSecurePassword(
            PasswordOptions(
                length = length.toUInt(),
                uppercase = true,
                lowercase = true,
                digits = true,
                symbols = symbols
            )
        )
    }

    fun checkPasswordStrength(password: String): PasswordStrength = evaluatePasswordStrength(password)

    suspend fun addEntry(draft: EntryDraft): Result<VaultEntry> = withContext(Dispatchers.IO) {
        val h = handle ?: return@withContext Result.failure(BridgeError.Locked())
        try {
            val created = h.addEntry(draft)
            reloadSnapshot()
            scheduleDebouncedSync()
            showToast("Entry saved")
            Result.success(created)
        } catch (e: PassException.Locked) {
            lock()
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun updateEntry(id: String, draft: EntryDraft): Result<VaultEntry> = withContext(Dispatchers.IO) {
        val h = handle ?: return@withContext Result.failure(BridgeError.Locked())
        try {
            val updated = h.updateEntry(id, draft)
            reloadSnapshot()
            scheduleDebouncedSync()
            showToast("Entry updated")
            Result.success(updated)
        } catch (e: PassException.Locked) {
            lock()
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun deleteEntry(id: String): Result<Unit> = withContext(Dispatchers.IO) {
        val h = handle ?: return@withContext Result.failure(BridgeError.Locked())
        try {
            h.deleteEntry(id)
            reloadSnapshot()
            scheduleDebouncedSync()
            showToast("Entry deleted")
            Result.success(Unit)
        } catch (e: PassException.Locked) {
            lock()
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun createFolder(name: String): Result<String> = withContext(Dispatchers.IO) {
        val h = handle ?: return@withContext Result.failure(BridgeError.Locked())
        try {
            val created = h.createFolder(name)
            reloadSnapshot()
            scheduleDebouncedSync()
            showToast("Folder created")
            Result.success(created)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun renameFolder(oldName: String, newName: String): Result<String> = withContext(Dispatchers.IO) {
        val h = handle ?: return@withContext Result.failure(BridgeError.Locked())
        try {
            val renamed = h.renameFolder(oldName, newName)
            reloadSnapshot()
            scheduleDebouncedSync()
            showToast("Folder renamed")
            Result.success(renamed)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun deleteFolder(name: String): Result<Unit> = withContext(Dispatchers.IO) {
        val h = handle ?: return@withContext Result.failure(BridgeError.Locked())
        try {
            h.deleteFolder(name)
            reloadSnapshot()
            scheduleDebouncedSync()
            showToast("Folder deleted")
            Result.success(Unit)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun linkPackageToEntry(entryId: String, packageName: String): Result<Unit> = withContext(Dispatchers.IO) {
        val h = handle ?: return@withContext Result.failure(BridgeError.Locked())
        try {
            h.addWebsitesToEntry(entryId, listOf("androidapp://$packageName"))
            reloadSnapshot()
            scheduleDebouncedSync()
            Result.success(Unit)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun changeMasterPassword(currentPassword: String, newPassword: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            val h = handle ?: return@withContext Result.failure(BridgeError.Locked())
            try {
                h.changeMasterPassword(currentPassword, newPassword)
                // Old biometric key no longer decrypts the vault; user can re-enroll with new password.
                if (keystore.hasBiometricVaultKey()) {
                    keystore.clearBiometricVaultKey()
                    _state.update { it.copy(biometryEnabled = false) }
                }
                localDirty = true
                showToast("Master password updated")
                syncNow(manual = false)
                Result.success(Unit)
            } catch (e: PassException) {
                Result.failure(Exception(formatPassError(e)))
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    // MARK: - Settings

    fun setAutoLockMinutes(minutes: Int) {
        prefs.autoLockMinutes = minutes
        _state.update { it.copy(autoLockMinutes = minutes) }
    }

    fun setClipboardClearSeconds(seconds: Int) {
        prefs.clipboardClearSeconds = seconds
        _state.update { it.copy(clipboardClearSeconds = seconds) }
    }

    // MARK: - Sync

    fun configureSync(serverUrl: String, token: String): Result<Unit> {
        return try {
            val trimmedUrl = serverUrl.trim()
            val trimmedToken = token.trim()
            syncClient.buildVaultEndpoint(trimmedUrl)
            require(trimmedToken.isNotEmpty()) { "Device token cannot be empty." }
            keystore.saveSyncToken(trimmedToken)
            prefs.syncServerUrl = trimmedUrl
            prefs.syncLastETag = null
            localDirty = true
            _state.update {
                it.copy(
                    isSyncConfigured = true,
                    syncServerUrl = trimmedUrl,
                    syncError = null,
                    syncUnauthorized = false,
                    syncNeedsNewPassword = null
                )
            }
            if (_state.value.isUnlocked) {
                syncNow(manual = true)
            }
            Result.success(Unit)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun disconnectSync() {
        debounceSyncJob?.cancel()
        debounceSyncJob = null
        syncJob?.cancel()
        syncJob = null
        keystore.clearSyncToken()
        prefs.clearSyncState()
        localDirty = false
        pendingResync = false
        _state.update {
            it.copy(
                isSyncConfigured = false,
                syncServerUrl = "",
                isSyncing = false,
                syncLastSyncedAtMs = 0L,
                syncError = null,
                syncUnauthorized = false,
                syncNeedsNewPassword = null
            )
        }
        showToast("Sync disconnected")
    }

    fun scheduleDebouncedSync() {
        val st = _state.value
        if (!st.isUnlocked || !st.isSyncConfigured || st.syncUnauthorized) return
        localDirty = true
        debounceSyncJob?.cancel()
        val epoch = lockEpoch
        debounceSyncJob = scope.launch {
            delay(5_000L)
            if (lockEpoch == epoch && _state.value.isUnlocked) {
                syncNow(manual = false)
            }
        }
    }

    fun syncNow(manual: Boolean = true) {
        val h = handle ?: return
        val url = prefs.syncServerUrl
        val token = keystore.loadSyncToken()
        if (url.isEmpty() || token.isNullOrEmpty()) return
        if (!manual && (_state.value.syncUnauthorized || _state.value.syncNeedsNewPassword != null)) return

        if (_state.value.isSyncing) {
            pendingResync = true
            return
        }

        debounceSyncJob?.cancel()
        debounceSyncJob = null
        val dirty = localDirty
        localDirty = false
        val epoch = lockEpoch
        val cachedETag = prefs.syncLastETag

        _state.update {
            it.copy(
                isSyncing = true,
                syncError = null,
                syncUnauthorized = if (manual) false else it.syncUnauthorized
            )
        }

        syncJob = scope.launch {
            val outcome = syncClient.sync(
                bridge = HandleSyncBridge(h),
                baseUrlRaw = url,
                token = token,
                cachedETag = cachedETag,
                localDirty = dirty
            )
            if (lockEpoch != epoch) return@launch
            applySyncOutcome(outcome, manual)
        }
    }

    suspend fun completePasswordRotation(newPassword: String): Result<Unit> {
        val h = handle ?: return Result.failure(BridgeError.Locked())
        val pending = _state.value.syncNeedsNewPassword
            ?: return Result.failure(IllegalStateException("No password rotation pending."))
        val url = prefs.syncServerUrl
        val token = keystore.loadSyncToken()
            ?: return Result.failure(IllegalStateException("Missing sync token."))
        val epoch = lockEpoch

        _state.update { it.copy(isSyncing = true) }
        val res = syncClient.completePasswordRotation(
            bridge = HandleSyncBridge(h),
            baseUrlRaw = url,
            token = token,
            pending = pending,
            newPassword = newPassword
        )
        if (lockEpoch != epoch) return Result.failure(BridgeError.Locked())

        return res.fold(
            onSuccess = { outcome ->
                // Key changed; invalidate old biometric key so user re-enrolls cleanly if desired.
                if (keystore.hasBiometricVaultKey()) {
                    keystore.clearBiometricVaultKey()
                    _state.update { it.copy(biometryEnabled = false) }
                }
                _state.update { it.copy(syncNeedsNewPassword = null) }
                withContext(Dispatchers.IO) { reloadSnapshot() }
                applySyncOutcome(outcome, manual = true)
                Result.success(Unit)
            },
            onFailure = { err ->
                _state.update { it.copy(isSyncing = false) }
                Result.failure(err)
            }
        )
    }

    private suspend fun applySyncOutcome(outcome: SyncOutcome, manual: Boolean) {
        when (outcome) {
            is SyncOutcome.Synced -> {
                prefs.syncLastETag = outcome.etag
                val now = System.currentTimeMillis()
                prefs.syncLastSyncedAtEpochMs = now
                if (outcome.pulled > 0) {
                    withContext(Dispatchers.IO) { reloadSnapshot() }
                }
                _state.update {
                    it.copy(
                        isSyncing = false,
                        syncLastSyncedAtMs = now,
                        syncError = null,
                        syncUnauthorized = false,
                        syncNeedsNewPassword = null
                    )
                }
                if (manual) {
                    val msg = when {
                        outcome.pulled > 0 && outcome.pushed -> "Synced (${outcome.pulled} pulled, pushed)"
                        outcome.pulled > 0 -> "Synced (${outcome.pulled} pulled)"
                        outcome.pushed -> "Changes uploaded"
                        else -> "Up to date"
                    }
                    showToast(msg)
                }
            }
            is SyncOutcome.UpToDate -> {
                val now = System.currentTimeMillis()
                prefs.syncLastSyncedAtEpochMs = now
                _state.update {
                    it.copy(isSyncing = false, syncLastSyncedAtMs = now, syncError = null, syncUnauthorized = false)
                }
                if (manual) showToast("Up to date")
            }
            is SyncOutcome.NeedsNewMasterPassword -> {
                _state.update {
                    it.copy(
                        isSyncing = false,
                        syncNeedsNewPassword = outcome.pending,
                        syncError = "Master password changed on another device."
                    )
                }
            }
            is SyncOutcome.Unauthorized -> {
                _state.update {
                    it.copy(
                        isSyncing = false,
                        syncUnauthorized = true,
                        syncError = "Sync token revoked or rejected."
                    )
                }
                if (manual) showToast("Sync unauthorized — check token")
            }
            is SyncOutcome.VaultLocked -> lock()
            is SyncOutcome.Failed -> {
                // Network failure never blocks local work.
                _state.update { it.copy(isSyncing = false, syncError = outcome.message) }
                if (manual) showToast(outcome.message)
            }
        }

        if (pendingResync) {
            pendingResync = false
            val st = _state.value
            if (st.isUnlocked && st.isSyncConfigured && !st.syncUnauthorized && st.syncNeedsNewPassword == null) {
                syncNow(manual = false)
            }
        }
    }

    // MARK: - Autofill matching (strict domain + package verification)

    fun findAutofillMatches(webDomain: String?, appPackage: String?): List<EntrySummary> {
        val entries = _state.value.entries
        if (entries.isEmpty()) return emptyList()
        val domainNorm = normalizeHost(webDomain)
        val pkgScheme = appPackage?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }?.let { "androidapp://$it" }

        return entries.filter { entry ->
            val allUrls = buildList {
                if (entry.website.isNotBlank()) add(entry.website)
                addAll(entry.extraWebsites)
            }
            allUrls.any { raw ->
                val lower = raw.trim().lowercase()
                if (pkgScheme != null && lower == pkgScheme) {
                    true
                } else if (domainNorm != null && !lower.startsWith("androidapp://")) {
                    val entryHost = normalizeHost(lower)
                    entryHost != null && hostMatches(domainNorm, entryHost)
                } else {
                    false
                }
            }
        }
    }

    private fun normalizeHost(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val trimmed = raw.trim().lowercase()
        val withoutScheme = trimmed.substringAfter("://", trimmed)
        val hostPort = withoutScheme.substringBefore('/').substringBefore('?').substringBefore('#')
        val host = hostPort.substringBefore(':').trimEnd('.')
        return host.takeIf { it.isNotEmpty() && !it.contains(' ') }
    }

    private fun hostMatches(targetHost: String, entryHost: String): Boolean {
        if (targetHost == entryHost) return true
        // Allow subdomain match only on full label boundaries (e.g. login.github.com matches github.com)
        if (targetHost.endsWith(".$entryHost")) return true
        if (entryHost.endsWith(".$targetHost") && targetHost.contains('.')) return true
        return false
    }

    private fun reloadSnapshot() {
        val h = handle ?: return
        val entries = h.listEntrySummaries("")
        val folders = h.listFolders()
        _state.update { it.copy(entries = entries, folders = folders) }
    }

    private fun formatPassError(e: PassException): String = when (e) {
        is PassException.InvalidPassword -> "Wrong master password or corrupted vault."
        is PassException.WeakPassword -> e.message ?: "Master password is too weak."
        is PassException.VaultMismatch -> "Remote server holds a different vault."
        is PassException.AlreadyExists -> "A vault already exists on this device."
        is PassException.Locked -> "Vault is locked."
        is PassException.KeyEpochMismatch -> "Remote vault is older than your current password."
        else -> e.message ?: "Vault error."
    }

    private class HandleSyncBridge(private val handle: VaultHandle) : VaultSyncBridge {
        override fun getKeyEpoch(): Long = mapError { handle.getKeyEpoch().toLong() }
        override fun exportEncryptedBytes(): ByteArray = mapError { handle.exportEncryptedBytes() }
        override fun mergeRemote(remoteBytes: ByteArray): BridgeMergeResult = mapError {
            val r = handle.mergeRemote(remoteBytes)
            BridgeMergeResult(pulled = r.pulled.toInt(), localAhead = r.localAhead)
        }
        override fun mergeRemoteWithNewPassword(remoteBytes: ByteArray, newPassword: String): BridgeMergeResult =
            mapError {
                val r = handle.mergeRemoteWithNewPassword(remoteBytes, newPassword)
                BridgeMergeResult(pulled = r.pulled.toInt(), localAhead = r.localAhead)
            }

        private inline fun <T> mapError(block: () -> T): T {
            return try {
                block()
            } catch (_: PassException.Locked) {
                throw BridgeError.Locked()
            } catch (_: PassException.InvalidPassword) {
                throw BridgeError.InvalidPassword()
            } catch (_: PassException.VaultMismatch) {
                throw BridgeError.VaultMismatch()
            } catch (_: PassException.KeyEpochMismatch) {
                throw BridgeError.KeyEpochMismatch()
            } catch (e: Exception) {
                throw BridgeError.Other(e.message ?: "Vault operation failed")
            }
        }
    }
}
