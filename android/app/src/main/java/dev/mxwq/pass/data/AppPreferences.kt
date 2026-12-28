package dev.mxwq.pass.data

import android.content.Context
import java.io.File

class AppPreferences(private val context: Context) {
    private val prefs = context.getSharedPreferences("pass_settings", Context.MODE_PRIVATE)

    /**
     * Vault lives strictly inside `noBackupFilesDir/pass/vault.passvault`.
     * Core creates the `pass/` directory with mode 0700; never use `filesDir` directly.
     */
    val vaultPath: String
        get() = File(File(context.noBackupFilesDir, "pass"), "vault.passvault").absolutePath

    var syncServerUrl: String
        get() = prefs.getString(KEY_SYNC_URL, "") ?: ""
        set(value) = prefs.edit().putString(KEY_SYNC_URL, value.trim()).apply()

    var syncLastSyncedAtEpochMs: Long
        get() = prefs.getLong(KEY_LAST_SYNC_MS, 0L)
        set(value) = prefs.edit().putLong(KEY_LAST_SYNC_MS, value).apply()

    var syncLastETag: String?
        get() = prefs.getString(KEY_LAST_ETAG, null)
        set(value) {
            if (value == null) prefs.edit().remove(KEY_LAST_ETAG).apply()
            else prefs.edit().putString(KEY_LAST_ETAG, value).apply()
        }

    var autoLockMinutes: Int
        get() = prefs.getInt(KEY_AUTO_LOCK_MIN, 5)
        set(value) = prefs.edit().putInt(KEY_AUTO_LOCK_MIN, value).apply()

    var clipboardClearSeconds: Int
        get() = prefs.getInt(KEY_CLIPBOARD_CLEAR_SEC, 30)
        set(value) = prefs.edit().putInt(KEY_CLIPBOARD_CLEAR_SEC, value).apply()

    var defaultPasswordLength: Int
        get() = prefs.getInt(KEY_PW_LEN, 20)
        set(value) = prefs.edit().putInt(KEY_PW_LEN, value).apply()

    var defaultIncludeSymbols: Boolean
        get() = prefs.getBoolean(KEY_PW_SYMBOLS, true)
        set(value) = prefs.edit().putBoolean(KEY_PW_SYMBOLS, value).apply()

    var collapsedFolders: Set<String>
        get() = prefs.getStringSet(KEY_COLLAPSED_FOLDERS, emptySet())?.toSet() ?: emptySet()
        set(value) = prefs.edit().putStringSet(KEY_COLLAPSED_FOLDERS, value).apply()

    fun clearSyncState() {
        prefs.edit()
            .remove(KEY_SYNC_URL)
            .remove(KEY_LAST_SYNC_MS)
            .remove(KEY_LAST_ETAG)
            .apply()
    }

    companion object {
        private const val KEY_SYNC_URL = "sync_server_url"
        private const val KEY_LAST_SYNC_MS = "sync_last_ms"
        private const val KEY_LAST_ETAG = "sync_last_etag"
        private const val KEY_AUTO_LOCK_MIN = "auto_lock_minutes"
        private const val KEY_CLIPBOARD_CLEAR_SEC = "clipboard_clear_seconds"
        private const val KEY_PW_LEN = "default_pw_length"
        private const val KEY_PW_SYMBOLS = "default_pw_symbols"
        private const val KEY_COLLAPSED_FOLDERS = "collapsed_folders"
    }
}
