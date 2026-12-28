package dev.mxwq.pass.ui.screens

import dev.mxwq.pass.SystemIntegrationSettings

import android.text.format.DateUtils
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.mxwq.pass.data.VaultUiState
import dev.mxwq.pass.ui.components.QrScannerDialog
import dev.mxwq.pass.ui.theme.PassColors

@Composable
fun SettingsScreen(
    state: VaultUiState,
    onBack: () -> Unit,
    onConfigureSync: (url: String, token: String) -> String?,
    onDisconnectSync: () -> Unit,
    onSyncNow: () -> Unit,
    onCompleteRotation: (newPassword: String, onDone: (String?) -> Unit) -> Unit,
    onToggleBiometrics: (enable: Boolean, masterPassword: String?, onDone: (String?) -> Unit) -> Unit,
    onSetAutoLockMinutes: (Int) -> Unit,
    onSetClipboardClearSeconds: (Int) -> Unit,
    onChangeMasterPassword: (current: String, next: String, onDone: (String?) -> Unit) -> Unit,
    onCreateFolder: (String) -> Unit,
    onDeleteFolder: (String) -> Unit
) {
    var syncUrl by remember(state.syncServerUrl) {
        mutableStateOf(state.syncServerUrl.ifBlank { "https://homesrv.tail4135d8.ts.net/pass-sync" })
    }
    var syncToken by remember { mutableStateOf("") }
    var syncConfigErr by remember { mutableStateOf<String?>(null) }
    var showScanner by remember { mutableStateOf(false) }

    var rotationPw by remember { mutableStateOf("") }
    var rotationErr by remember { mutableStateOf<String?>(null) }

    var showBioConfirm by remember { mutableStateOf(false) }
    var bioMasterPw by remember { mutableStateOf("") }
    var bioErr by remember { mutableStateOf<String?>(null) }

    var showChangePw by remember { mutableStateOf(false) }
    var curPw by remember { mutableStateOf("") }
    var newPw by remember { mutableStateOf("") }
    var confirmPw by remember { mutableStateOf("") }
    var changePwErr by remember { mutableStateOf<String?>(null) }

    var newFolderName by remember { mutableStateOf("") }

    if (showScanner) {
        QrScannerDialog(
            onDismiss = { showScanner = false },
            onScanned = { qr ->
                qr.serverUrl?.let { syncUrl = it }
                qr.token?.let { syncToken = it }
                showScanner = false
            }
        )
    }

    val dark = MaterialTheme.colorScheme.surface.luminance() < 0.5f
    val warning = if (dark) PassColors.WarningDark else PassColors.WarningLight
    Surface(Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .safeDrawingPadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(28.dp)
        ) {
            Row(
                modifier = Modifier.widthIn(max = 664.dp).fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                }
                Text(
                    "Settings", modifier = Modifier.semantics { heading() },
                    style = MaterialTheme.typography.headlineMedium.copy(fontSize = 30.sp, fontWeight = FontWeight.SemiBold)
                )
            }
            SettingsSection("ANDROID") { SystemIntegrationSettings() }
            SettingsSection("SYNC") {
                if (state.isSyncConfigured) {
                    val statusText = when {
                        state.isSyncing -> "Syncing…"
                        state.syncError != null -> state.syncError
                        state.syncLastSyncedAtMs > 0L -> "Last synced ${
                            DateUtils.getRelativeTimeSpanString(state.syncLastSyncedAtMs)
                        }"
                        else -> "Connected"
                    }
                    val failed = state.syncUnauthorized || (state.syncError != null && state.syncNeedsNewPassword == null)
                    val statusColor = when {
                        failed -> MaterialTheme.colorScheme.error
                        state.syncNeedsNewPassword != null -> warning
                        state.isSyncing -> MaterialTheme.colorScheme.secondary
                        dark -> PassColors.SuccessDark
                        else -> PassColors.SuccessLight
                    }
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(Modifier.size(8.dp).background(statusColor, CircleShape))
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                state.syncServerUrl,
                                style = MaterialTheme.typography.bodyMedium.copy(
                                    fontFamily = FontFamily.Monospace, fontSize = 13.sp, fontWeight = FontWeight.Medium
                                )
                            )
                            Text(
                                statusText, style = MaterialTheme.typography.bodySmall,
                                color = if (failed || (dark && state.syncNeedsNewPassword != null)) {
                                    statusColor
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                }
                            )
                        }
                    }

                    if (state.syncNeedsNewPassword != null) {
                        Surface(
                            color = warning.copy(alpha = 0.12f),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    "Master password was changed on another device. Enter the new password to keep local edits and switch keys:",
                                    style = MaterialTheme.typography.bodySmall
                                )
                                PassFormField(
                                    "New Master Password", rotationPw, { rotationPw = it; rotationErr = null },
                                    Modifier.widthIn(max = 340.dp), secret = true
                                )
                                if (rotationErr != null) {
                                    Text(rotationErr!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                                }
                                Button(
                                    shape = MaterialTheme.shapes.medium,
                                    onClick = {
                                        onCompleteRotation(rotationPw) { err ->
                                            if (err == null) rotationPw = "" else rotationErr = err
                                        }
                                    },
                                    enabled = rotationPw.isNotEmpty() && !state.isSyncing
                                ) {
                                    Text("Adopt New Password & Sync")
                                }
                            }
                        }
                    }

                    Row(Modifier.widthIn(max = 340.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            shape = MaterialTheme.shapes.medium,
                            onClick = onSyncNow,
                            enabled = !state.isSyncing,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (state.isSyncing) "Syncing…" else "Sync Now")
                        }
                        OutlinedButton(
                            shape = MaterialTheme.shapes.medium,
                            onClick = {
                                onDisconnectSync()
                                syncToken = ""
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Disconnect", color = MaterialTheme.colorScheme.error)
                        }
                    }
                } else {
                    PassFormField(
                        "Server URL (HTTPS)", syncUrl, { syncUrl = it; syncConfigErr = null },
                        Modifier.widthIn(max = 420.dp), mono = true
                    )
                    PassFormField(
                        "Device Token", syncToken, { syncToken = it; syncConfigErr = null },
                        Modifier.widthIn(max = 420.dp), secret = true
                    ) {
                        IconButton(onClick = { showScanner = true }) {
                            Icon(Icons.Default.QrCodeScanner, contentDescription = "Scan QR")
                        }
                    }
                    if (syncConfigErr != null) {
                        Text(syncConfigErr!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                    Button(
                        shape = MaterialTheme.shapes.medium,
                        onClick = {
                            val err = onConfigureSync(syncUrl, syncToken)
                            syncConfigErr = err
                            if (err == null) syncToken = ""
                        },
                        enabled = syncUrl.isNotBlank() && syncToken.isNotBlank()
                    ) {
                        Text("Connect & Sync")
                    }
                }
            }

            SettingsSection("CLIPBOARD") {
                Text("Clear copied passwords after", style = MaterialTheme.typography.bodyMedium)
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                ) {
                    for ((label, secs) in listOf("10s" to 10, "20s" to 20, "30s" to 30, "60s" to 60, "Never" to 0)) {
                        PassOption(label, state.clipboardClearSeconds == secs) { onSetClipboardClearSeconds(secs) }
                    }
                }
            }

            SettingsSection("SECURITY") {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Biometric Unlock", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                        Text(
                            "Keystore-encrypted vault key, invalidated on new biometric enrollment",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        modifier = Modifier.semantics { contentDescription = "Biometric Unlock" },
                        checked = state.biometryEnabled,
                        onCheckedChange = { wantEnable ->
                            if (wantEnable) {
                                showBioConfirm = true
                                bioErr = null
                            } else {
                                showBioConfirm = false
                                onToggleBiometrics(false, null) {}
                            }
                        }
                    )
                }

                if (showBioConfirm && !state.biometryEnabled) {
                    Column(Modifier.widthIn(max = 380.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        PassFormField(
                            "Confirm Master Password", bioMasterPw, { bioMasterPw = it; bioErr = null }, secret = true
                        )
                        if (bioErr != null) {
                            Text(bioErr!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                shape = MaterialTheme.shapes.medium,
                                onClick = {
                                    onToggleBiometrics(true, bioMasterPw) { err ->
                                        if (err == null) {
                                            bioMasterPw = ""
                                            showBioConfirm = false
                                        } else {
                                            bioErr = err
                                        }
                                    }
                                },
                                enabled = bioMasterPw.isNotEmpty()
                            ) {
                                Text("Enable")
                            }
                            OutlinedButton(
                                shape = MaterialTheme.shapes.medium,
                                onClick = { showBioConfirm = false; bioMasterPw = "" }
                            ) {
                                Text("Cancel")
                            }
                        }
                    }
                }

                Text("Auto-lock in background", style = MaterialTheme.typography.bodyMedium)
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                ) {
                    for ((label, mins) in listOf("1m" to 1, "5m" to 5, "10m" to 10, "30m" to 30, "Never" to 0)) {
                        PassOption(label, state.autoLockMinutes == mins) { onSetAutoLockMinutes(mins) }
                    }
                }

                OutlinedButton(
                    onClick = { showChangePw = !showChangePw; changePwErr = null },
                    shape = MaterialTheme.shapes.medium
                ) {
                    Text("Change Master Password")
                }

                if (showChangePw) {
                    Column(Modifier.widthIn(max = 380.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        PassFormField("Current Password", curPw, { curPw = it }, secret = true)
                        PassFormField("New Password", newPw, { newPw = it }, secret = true)
                        PassFormField("Confirm New Password", confirmPw, { confirmPw = it }, secret = true)
                        if (changePwErr != null) {
                            Text(changePwErr!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                        }
                        Button(
                            shape = MaterialTheme.shapes.medium,
                            onClick = {
                                if (newPw != confirmPw) {
                                    changePwErr = "New passwords do not match."
                                    return@Button
                                }
                                onChangeMasterPassword(curPw, newPw) { err ->
                                    if (err == null) {
                                        curPw = ""; newPw = ""; confirmPw = ""
                                        showChangePw = false
                                    } else {
                                        changePwErr = err
                                    }
                                }
                            },
                            enabled = curPw.isNotEmpty() && newPw.isNotEmpty()
                        ) {
                            Text("Update Master Password")
                        }
                    }
                }
            }

            SettingsSection("FOLDERS") {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.Bottom,
                    modifier = Modifier.widthIn(max = 420.dp).fillMaxWidth()
                ) {
                    PassFormField(
                        "New folder", newFolderName, { newFolderName = it },
                        Modifier.weight(1f), hint = "Work/Cloud"
                    )
                    Button(
                        shape = MaterialTheme.shapes.medium,
                        onClick = {
                            if (newFolderName.isNotBlank()) {
                                onCreateFolder(newFolderName.trim())
                                newFolderName = ""
                            }
                        },
                        enabled = newFolderName.isNotBlank()
                    ) {
                        Text("Add")
                    }
                }

                for (folder in state.folders) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(folder, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                        IconButton(onClick = { onDeleteFolder(folder) }) {
                            Icon(
                                Icons.Default.Delete,
                                contentDescription = "Delete folder $folder",
                                tint = MaterialTheme.colorScheme.error
                            )
                        }
                    }
                }
            }

            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun SettingsSection(
    title: String,
    content: @Composable () -> Unit
) {
    Column(
        modifier = Modifier.widthIn(max = 664.dp).fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            title,
            modifier = Modifier.semantics { heading() },
            style = MaterialTheme.typography.labelSmall,
            letterSpacing = 1.3.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        content()
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
    }
}
