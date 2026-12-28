package dev.mxwq.pass

import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Intent
import android.credentials.CredentialManager
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.autofill.AutofillManager
import android.widget.Toast
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect

internal enum class ShortcutDestination { Search, Create }

internal fun shortcutDestination(action: String?, unlocked: Boolean): ShortcutDestination? {
    if (!unlocked) return null
    return when (action) {
        "dev.mxwq.pass.SEARCH" -> ShortcutDestination.Search
        "dev.mxwq.pass.CREATE" -> ShortcutDestination.Create
        else -> null
    }
}

internal fun supportsSystemCredentials(api: Int) = api >= 34

internal fun isPassAutofillProvider(packageName: String?, className: String?) =
    packageName == "dev.mxwq.pass" &&
        className == "dev.mxwq.pass.autofill.PassAutofillService"

@Composable
internal fun SystemIntegrationSettings() {
    val context = LocalContext.current
    var autofill by remember { mutableStateOf(false) }
    var credentials by remember { mutableStateOf(false) }
    val provider = remember { ComponentName(context, "dev.mxwq.pass.credentials.PassCredentialProviderService") }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        val selected = context.getSystemService(AutofillManager::class.java)?.autofillServiceComponentName
        autofill = isPassAutofillProvider(selected?.packageName, selected?.className)
        if (Build.VERSION.SDK_INT >= 34) {
            credentials = runCatching {
                context.getSystemService(CredentialManager::class.java)
                    ?.isEnabledCredentialProviderService(provider) == true
            }.getOrDefault(false)
        }
    }
    fun settings(intent: Intent) {
        if (runCatching { context.startActivity(intent) }.isFailure) {
            Toast.makeText(context, "Open Passwords & autofill in Android settings.", Toast.LENGTH_LONG).show()
        }
    }
    IntegrationAction("Autofill", if (autofill) "Enabled · Gboard and apps" else "Apps and websites",
        if (autofill) "Manage" else "Enable") {
        settings(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:${context.packageName}")))
    }
    if (supportsSystemCredentials(Build.VERSION.SDK_INT)) {
        IntegrationAction("Passwords & passkeys", if (credentials) "Enabled" else "Choose Pass as a provider",
            if (credentials) "Manage" else "Enable") {
            if (Build.VERSION.SDK_INT >= 34) {
                runCatching {
                    androidx.credentials.CredentialManager.create(context).createSettingsPendingIntent().send()
                }.onFailure { settings(Intent(Settings.ACTION_SYNC_SETTINGS)) }
            }
        }
    }
    if (Build.VERSION.SDK_INT >= 33) {
        IntegrationAction("Lock Pass", "Quick Settings tile", "Add tile") {
            val label = context.getString(R.string.lock_tile)
            runCatching {
                context.getSystemService(StatusBarManager::class.java).requestAddTileService(
                    ComponentName(context, LockVaultTile::class.java), label,
                    Icon.createWithResource(context, R.drawable.ic_lock_tile), context.mainExecutor
                ) { result ->
                    val message = when (result) {
                        StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED -> "Tile added"
                        StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED -> "Tile already added"
                        else -> "Add Lock Pass from Quick Settings → Edit"
                    }
                    Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
                }
            }.onFailure { Toast.makeText(context, "Edit Quick Settings to add Lock Pass.", Toast.LENGTH_LONG).show() }
        }
    }
    Text("Pass verifies you for every request. If your browser omits the site, check the address before choosing an entry.",
        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun IntegrationAction(title: String, status: String, action: String, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(end = 8.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(status, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        TextButton(onClick) { Text(action) }
    }
}
