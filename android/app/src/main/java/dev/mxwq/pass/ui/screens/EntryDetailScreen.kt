package dev.mxwq.pass.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import dev.mxwq.pass.ui.components.StrengthProgressBar
import androidx.compose.material3.HorizontalDivider
import androidx.compose.foundation.isSystemInDarkTheme
import dev.mxwq.pass.ui.theme.strengthColor
import uniffi.pass_core.PasswordStrength
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import uniffi.pass_core.TotpCode
import uniffi.pass_core.VaultEntry

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EntryDetailScreen(
    entry: VaultEntry,
    onEvaluateStrength: (String) -> PasswordStrength,
    onGetTotp: () -> TotpCode?,
    onBack: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
    onCopy: (label: String, value: String, sensitive: Boolean) -> Unit
) {
    var revealPassword by remember(entry.id) { mutableStateOf(false) }
    var showDeleteConfirm by remember { mutableStateOf(false) }
    var tick by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }

    val hasTotp = entry.totpSecret.trim().isNotEmpty()
    LaunchedEffect(entry.id, hasTotp) {
        if (hasTotp) {
            while (true) {
                tick = System.currentTimeMillis() / 1000L
                delay(1000)
            }
        }
    }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            title = { Text("Delete \"${entry.title}\"?") },
            text = { Text("This entry will be removed from your vault and synced across devices.") },
            confirmButton = {
                TextButton(onClick = { showDeleteConfirm = false; onDelete() }) {
                    Text("Delete", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteConfirm = false }) { Text("Cancel") }
            }
        )
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        topBar = {
            TopAppBar(
                title = {},
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    IconButton(onClick = onEdit) {
                        Icon(Icons.Default.Edit, contentDescription = "Edit")
                    }
                    IconButton(onClick = { showDeleteConfirm = true }) {
                        Icon(
                            Icons.Default.Delete,
                            contentDescription = "Delete",
                            tint = MaterialTheme.colorScheme.error
                        )
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(24.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    listOf(entry.category, entry.folder).filter { it.isNotBlank() }.joinToString("  ·  "),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    entry.title,
                    style = MaterialTheme.typography.headlineLarge,
                    fontWeight = FontWeight.SemiBold
                )
                if (entry.subtitle.isNotBlank()) {
                    Text(
                        entry.subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            if (entry.username.isNotEmpty()) {
                DetailCard(
                    label = if ('@' in entry.username) "EMAIL" else "USERNAME",
                    monospace = true,
                    value = entry.username,
                    onCopy = { onCopy("Username", entry.username, false) }
                )
            }

            if (entry.password.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                "PASSWORD",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(Modifier.height(4.dp))
                            if (revealPassword) {
                                val accent = MaterialTheme.colorScheme.secondary
                                val styled = remember(entry.password, accent) {
                                    buildAnnotatedString {
                                        for (ch in entry.password) {
                                            if (ch.isDigit()) {
                                                withStyle(SpanStyle(color = accent)) { append(ch) }
                                            } else {
                                                append(ch)
                                            }
                                        }
                                    }
                                }
                                Text(
                                    styled,
                                    style = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace)
                                )
                            } else {
                                Text(
                                    "••••••••••••",
                                    style = MaterialTheme.typography.bodyLarge
                                )
                            }
                        }
                        IconButton(onClick = { revealPassword = !revealPassword }) {
                            Icon(
                                if (revealPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                contentDescription = "Toggle password"
                            )
                        }
                        IconButton(onClick = { onCopy("Password", entry.password, true) }) {
                            Icon(Icons.Default.ContentCopy, contentDescription = "Copy password")
                        }
                    }
                    val strength = remember(entry.password) { onEvaluateStrength(entry.password) }
                    val score = strength.score.toInt()
                    val tint = strengthColor(score, isSystemInDarkTheme())
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        StrengthProgressBar(
                            progress = score / 100f,
                            color = tint,
                            trackColor = MaterialTheme.colorScheme.surfaceVariant,
                            height = 4.dp,
                            modifier = Modifier.weight(1f)
                        )
                        Spacer(Modifier.width(10.dp))
                        Text("$score% ${strength.label}", style = MaterialTheme.typography.labelMedium, color = tint)
                    }
                }
            }

            if (hasTotp) {
                val totp = remember(entry.id, tick) { onGetTotp() }
                if (totp != null) {
                    val period = totp.period.toInt().coerceAtLeast(1)
                    val remaining = totp.remainingSeconds.toInt().coerceIn(0, period)
                    val formatted = if (totp.code.length == 6) {
                        "${totp.code.substring(0, 3)} ${totp.code.substring(3)}"
                    } else totp.code

                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    "ONE-TIME CODE (2FA)",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    formatted,
                                    style = MaterialTheme.typography.headlineSmall.copy(
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.SemiBold
                                    ),
                                    color = MaterialTheme.colorScheme.secondary
                                )
                            }
                            Box(contentAlignment = Alignment.Center, modifier = Modifier.size(36.dp)) {
                                CircularProgressIndicator(
                                    progress = { remaining.toFloat() / period.toFloat() },
                                    strokeWidth = 3.dp,
                                    modifier = Modifier.size(34.dp)
                                )
                                Text(
                                    "$remaining",
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                            Spacer(Modifier.width(4.dp))
                            IconButton(onClick = { onCopy("2FA Code", totp.code, true) }) {
                                Icon(Icons.Default.ContentCopy, contentDescription = "Copy 2FA code")
                            }
                        }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                }
            }

            val websites = buildList {
                if (entry.website.isNotBlank()) add(entry.website)
                addAll(entry.extraWebsites.filter { it.isNotBlank() })
            }
            if (websites.isNotEmpty()) {
                Surface(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            if (websites.size > 1) "WEBSITES & APPS" else "WEBSITE",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        for (site in websites) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    site,
                                    style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                                    modifier = Modifier.weight(1f)
                                )
                                IconButton(onClick = { onCopy("Website", site, false) }) {
                                    Icon(Icons.Default.ContentCopy, contentDescription = "Copy URL")
                                }
                            }
                        }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                }
            }

            if (entry.notes.isNotBlank()) {
                DetailCard(
                    label = "NOTES",
                    value = entry.notes,
                    onCopy = { onCopy("Notes", entry.notes, true) }
                )
            }
        }
    }
}

@Composable
private fun DetailCard(
    label: String,
    value: String,
    monospace: Boolean = false,
    onCopy: () -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    label,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(4.dp))
                Text(value, style = MaterialTheme.typography.bodyLarge.copy(
                    fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default
                ))
            }
            IconButton(onClick = onCopy) {
                Icon(Icons.Default.ContentCopy, contentDescription = "Copy $label")
            }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
    }
}
