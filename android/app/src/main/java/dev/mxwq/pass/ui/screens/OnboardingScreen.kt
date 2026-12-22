package dev.mxwq.pass.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.mxwq.pass.ui.components.QrScannerDialog
import dev.mxwq.pass.ui.theme.strengthColor
import uniffi.pass_core.PasswordStrength

@Composable
fun OnboardingScreen(
    isBusy: Boolean,
    errorMessage: String?,
    onEvaluateStrength: (String) -> PasswordStrength,
    onConnectAndImport: (serverUrl: String, token: String, masterPassword: String) -> Unit,
    onCreateLocal: (masterPassword: String) -> Unit
) {
    var mode by remember { mutableIntStateOf(0) } // 0 = Connect Server, 1 = Create Local
    var serverUrl by remember { mutableStateOf("https://twoogether.duckdns.org/pass-sync") }
    var token by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var showScanner by remember { mutableStateOf(false) }
    var localError by remember { mutableStateOf<String?>(null) }

    if (showScanner) {
        QrScannerDialog(
            onDismiss = { showScanner = false },
            onScanned = { qr ->
                qr.serverUrl?.let { serverUrl = it }
                qr.token?.let { token = it }
                showScanner = false
            }
        )
    }

    val colors = MaterialTheme.colorScheme
    VaultForm(
        title = if (mode == 0) "Pass Vault" else "Create Vault",
        subtitle = if (mode == 0) "Connect to your sync server to open your vault"
            else "Encrypted locally with Argon2id + XChaCha20-Poly1305"
    ) {
        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
            listOf("Connect Server", "Create New").forEachIndexed { index, label ->
                SegmentedButton(
                    selected = mode == index,
                    onClick = { mode = index; localError = null },
                    modifier = Modifier.heightIn(min = 48.dp),
                    shape = SegmentedButtonDefaults.itemShape(index, 2, MaterialTheme.shapes.medium)
                ) {
                    Text(label, fontSize = 13.sp, textAlign = TextAlign.Center)
                }
            }
        }

        if (mode == 0) {
            VaultField(
                value = serverUrl,
                onValueChange = { serverUrl = it },
                label = "Sync server URL (HTTPS)",
                visible = true,
                keyboardType = KeyboardType.Uri,
                imeAction = ImeAction.Next
            )
            VaultField(
                value = token,
                onValueChange = { token = it },
                label = "Device token (ps_…)",
                imeAction = ImeAction.Next,
                trailingIcon = {
                    IconButton(onClick = { showScanner = true }) {
                        Icon(Icons.Default.QrCodeScanner, contentDescription = "Scan QR", Modifier.size(20.dp))
                    }
                }
            )
            OutlinedButton(
                onClick = { showScanner = true },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.surfaceVariant,
                    contentColor = colors.onSurface
                ),
                border = BorderStroke(1.dp, colors.outline),
                shape = MaterialTheme.shapes.medium
            ) {
                Icon(Icons.Default.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.size(8.dp))
                Text("Scan QR Code", fontSize = 13.sp)
            }
        }

        VaultField(
            value = password,
            onValueChange = { password = it },
            label = "Master password",
            visible = showPassword,
            onToggle = { showPassword = !showPassword },
            imeAction = if (mode == 0) ImeAction.Done else ImeAction.Next
        )
        if (mode == 1) {
            if (password.isNotEmpty()) {
                val strength = remember(password) { onEvaluateStrength(password) }
                val score = strength.score.toInt()
                val dark = colors.surface.luminance() < 0.5f
                val color = strengthColor(score, dark)
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    LinearProgressIndicator(
                        progress = { (score / 100f).coerceIn(0f, 1f) },
                        color = color,
                        trackColor = colors.outline,
                        modifier = Modifier.weight(1f).height(2.dp)
                    )
                    Text("$score% ${strength.label}", style = MaterialTheme.typography.labelSmall, color = color)
                }
            }
            VaultField(
                value = confirmPassword,
                onValueChange = { confirmPassword = it },
                label = "Confirm master password",
                visible = showPassword
            )
        }

        VaultError(localError ?: errorMessage)
        VaultButton(
            label = if (mode == 0) "Download & Open Vault" else "Create Vault",
            isBusy = isBusy,
            modifier = Modifier.fillMaxWidth().padding(top = 4.dp)
        ) {
            localError = null
            if (mode == 0) {
                when {
                    !serverUrl.trim().startsWith("https://", ignoreCase = true) ->
                        localError = "Server URL must start with https://"
                    token.isBlank() || password.isEmpty() ->
                        localError = "Enter token and master password."
                    else -> onConnectAndImport(serverUrl.trim(), token.trim(), password)
                }
            } else if (password != confirmPassword) {
                localError = "Passwords do not match."
            } else {
                onCreateLocal(password)
            }
        }
        Text(
            "Vault is stored encrypted in app no-backup storage (0700). Cloud backups are disabled.",
            style = MaterialTheme.typography.bodySmall,
            color = colors.onSurfaceVariant
        )
    }
}
