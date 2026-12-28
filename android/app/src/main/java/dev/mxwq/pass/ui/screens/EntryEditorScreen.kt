package dev.mxwq.pass.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Casino
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import dev.mxwq.pass.ui.components.StrengthProgressBar
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.mxwq.pass.ui.theme.strengthColor
import uniffi.pass_core.EntryDraft
import uniffi.pass_core.PasswordStrength
import uniffi.pass_core.VaultEntry

@Composable
fun EntryEditorScreen(
    existing: VaultEntry?,
    availableFolders: List<String>,
    onGeneratePassword: () -> String,
    onEvaluateStrength: (String) -> PasswordStrength,
    onCancel: () -> Unit,
    onSave: (EntryDraft) -> Unit
) {
    var title by remember(existing?.id) { mutableStateOf(existing?.title ?: "") }
    var subtitle by remember(existing?.id) { mutableStateOf(existing?.subtitle ?: "") }
    var folder by remember(existing?.id) { mutableStateOf(existing?.folder ?: "") }
    var username by remember(existing?.id) { mutableStateOf(existing?.username ?: "") }
    var password by remember(existing?.id) { mutableStateOf(existing?.password ?: "") }
    var showPassword by remember(existing?.id) { mutableStateOf(false) }
    var website by remember(existing?.id) { mutableStateOf(existing?.website ?: "") }
    var extraWebsitesText by remember(existing?.id) {
        mutableStateOf(existing?.extraWebsites?.joinToString("\n") ?: "")
    }
    var totpSecret by remember(existing?.id) { mutableStateOf(existing?.totpSecret ?: "") }
    var notes by remember(existing?.id) { mutableStateOf(existing?.notes ?: "") }
    var validationError by remember(existing?.id) { mutableStateOf<String?>(null) }
    val titleFocus = remember { FocusRequester() }

    Surface(Modifier.fillMaxSize()) {
        Column(Modifier.safeDrawingPadding(), horizontalAlignment = Alignment.CenterHorizontally) {
            Column(
                modifier = Modifier.weight(1f).widthIn(max = 704.dp).fillMaxWidth()
                    .verticalScroll(rememberScrollState()).padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(18.dp)
            ) {
                Text(
                    if (existing == null) "New Entry" else "Edit Entry",
                    style = MaterialTheme.typography.headlineSmall.copy(fontSize = 26.sp),
                    modifier = Modifier.semantics { heading() }
                )
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    PassFormField(
                        "Title *", title, { title = it; validationError = null },
                        modifier = Modifier.weight(1f), focusRequester = titleFocus,
                        invalid = validationError != null
                    )
                    PassFormField("Folder", folder, { folder = it }, Modifier.weight(1f), hint = "Work / Personal")
                }
                if (availableFolders.isNotEmpty()) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.horizontalScroll(rememberScrollState())
                    ) {
                        for (f in availableFolders) {
                            PassOption(f, folder.equals(f, ignoreCase = true)) { folder = f }
                        }
                    }
                }
                PassFormField("Username / Email / Phone", username, { username = it }, mono = true)
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    PassFormField(
                        "Password", password, { password = it },
                        secret = true, revealed = showPassword, mono = true
                    ) {
                        IconButton(onClick = { password = onGeneratePassword(); showPassword = true }) {
                            Icon(Icons.Default.Casino, contentDescription = "Generate strong password")
                        }
                        IconButton(onClick = { showPassword = !showPassword }) {
                            Icon(
                                if (showPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                contentDescription = if (showPassword) "Hide password" else "Show password"
                            )
                        }
                    }
                    if (password.isNotEmpty()) {
                        val strength = remember(password) { onEvaluateStrength(password) }
                        val score = strength.score.toInt()
                        val dark = MaterialTheme.colorScheme.surface.luminance() < 0.5f
                        val color = strengthColor(score, dark)
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            StrengthProgressBar(
                                progress = score / 100f,
                                color = color,
                                trackColor = MaterialTheme.colorScheme.outline,
                                height = 3.dp,
                                modifier = Modifier.weight(1f)
                            )
                            Text("$score% ${strength.label}", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
                PassFormField("Website or androidapp://package", website, { website = it }, mono = true)
                PassFormField(
                    "Additional websites / apps (one per line)", extraWebsitesText,
                    { extraWebsitesText = it }, minLines = 2, maxLines = 4, mono = true
                )
                PassFormField("2FA secret (Base32 or otpauth://)", totpSecret, { totpSecret = it }, mono = true)
                PassFormField("Subtitle (optional)", subtitle, { subtitle = it })
                PassFormField("Notes", notes, { notes = it }, minLines = 3, maxLines = 6)
            }
            Column(Modifier.widthIn(max = 704.dp).fillMaxWidth().padding(horizontal = 20.dp, vertical = 8.dp)) {
                validationError?.let {
                    Text(
                        it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Button(
                        modifier = Modifier.weight(1f, fill = false),
                        shape = MaterialTheme.shapes.medium,
                        onClick = {
                            if (title.trim().isEmpty()) {
                                validationError = "Title is required."
                                titleFocus.requestFocus()
                                return@Button
                            }
                            val extras = extraWebsitesText
                                .lines()
                                .map { it.trim() }
                                .filter { it.isNotEmpty() }
                            onSave(
                                EntryDraft(
                                    title = title.trim(),
                                    subtitle = subtitle.trim(),
                                    category = existing?.category ?: "LOGIN",
                                    folder = folder.trim(),
                                    username = username.trim(),
                                    password = password,
                                    website = website.trim(),
                                    extraWebsites = extras,
                                    totpSecret = totpSecret.trim(),
                                    notes = notes
                                )
                            )
                        }
                    ) {
                        Text(if (existing == null) "Create Entry" else "Save Changes")
                    }
                    OutlinedButton(onClick = onCancel, shape = MaterialTheme.shapes.medium) { Text("Cancel") }
                }
            }
        }
    }
}

@Composable
internal fun PassOption(label: String, selected: Boolean, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    FilterChip(
        selected = selected,
        onClick = onClick,
        modifier = Modifier.widthIn(min = 48.dp),
        label = { Text(label, style = MaterialTheme.typography.labelMedium) },
        shape = MaterialTheme.shapes.small,
        colors = FilterChipDefaults.filterChipColors(
            containerColor = colors.surfaceVariant,
            labelColor = colors.onSurfaceVariant,
            selectedContainerColor = colors.primary,
            selectedLabelColor = colors.onPrimary
        )
    )
}

@Composable
internal fun PassFormField(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    hint: String? = null,
    mono: Boolean = false,
    secret: Boolean = false,
    revealed: Boolean = false,
    minLines: Int = 1,
    maxLines: Int = 1,
    focusRequester: FocusRequester? = null,
    invalid: Boolean = false,
    trailing: @Composable (() -> Unit)? = null
) {
    val colors = MaterialTheme.colorScheme
    val interaction = remember { MutableInteractionSource() }
    val focused by interaction.collectIsFocusedAsState()
    val border = when {
        invalid -> colors.error
        focused -> colors.primary
        else -> colors.outline
    }
    val shape = MaterialTheme.shapes.medium
    Column(modifier, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            label.uppercase(), style = MaterialTheme.typography.labelSmall,
            letterSpacing = 1.3.sp, color = colors.onSurfaceVariant
        )
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = Modifier.fillMaxWidth()
                .then(if (focusRequester != null) Modifier.focusRequester(focusRequester) else Modifier)
                .semantics { contentDescription = label }
                .background(colors.surfaceVariant, shape).border(1.dp, border, shape),
            interactionSource = interaction,
            singleLine = maxLines == 1,
            minLines = minLines,
            maxLines = maxLines,
            textStyle = MaterialTheme.typography.bodyMedium.copy(
                color = colors.onSurface, fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default
            ),
            cursorBrush = SolidColor(colors.primary),
            keyboardOptions = if (secret) KeyboardOptions(keyboardType = KeyboardType.Password) else KeyboardOptions.Default,
            visualTransformation = if (secret && !revealed) PasswordVisualTransformation() else VisualTransformation.None,
            decorationBox = { input ->
                Row(Modifier.heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.weight(1f).padding(horizontal = 12.dp, vertical = 10.dp)) {
                        if (value.isEmpty() && hint != null) {
                            Text(hint, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant, maxLines = 1)
                        }
                        input()
                    }
                    trailing?.invoke()
                }
            }
        )
    }
}
