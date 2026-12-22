package dev.mxwq.pass.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.border
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.layout.heightIn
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.mxwq.pass.data.VaultUiState
import dev.mxwq.pass.ui.theme.PassColors
import kotlinx.coroutines.delay
import uniffi.pass_core.EntrySummary
import uniffi.pass_core.TotpCode

private const val FILTER_ALL = "__ALL__"
private const val FILTER_2FA = "__2FA__"

class VaultListState {
    var focusSearch by mutableStateOf(false)
    fun requestSearch() {
        query = ""
        filter = FILTER_ALL
        focusSearch = true
    }
    var query by mutableStateOf("")
    var filter by mutableStateOf(FILTER_ALL)
    val scroll = LazyListState()
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultListScreen(
    state: VaultUiState,
    listState: VaultListState,
    selectedId: String?,
    onSelectEntry: (String) -> Unit,
    onCreateEntry: () -> Unit,
    onOpenSettings: () -> Unit,
    onSyncNow: () -> Unit,
    onLock: () -> Unit,
    onGetTotp: (String) -> TotpCode?,
    onCopyTotp: (String, String) -> Unit
) {
    val query = listState.query
    val searchFocus = remember { FocusRequester() }
    LaunchedEffect(listState.focusSearch) {
        if (listState.focusSearch) {
            searchFocus.requestFocus()
            listState.focusSearch = false
        }
    }
    val selectedFilter = listState.filter
    var foldersOpen by remember { mutableStateOf(false) }
    LaunchedEffect(state.folders, selectedFilter) {
        if (selectedFilter != FILTER_ALL && selectedFilter != FILTER_2FA && selectedFilter !in state.folders) {
            listState.filter = FILTER_ALL
        }
    }
    var tick by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }

    LaunchedEffect(selectedFilter) {
        if (selectedFilter == FILTER_2FA) {
            while (true) {
                tick = System.currentTimeMillis() / 1000L
                delay(1000)
            }
        }
    }

    val filtered = remember(state.entries, query, selectedFilter) {
        val q = query.trim().lowercase()
        val matches = state.entries.filter { e ->
            val filterMatch = when (selectedFilter) {
                FILTER_ALL -> true
                FILTER_2FA -> e.hasTotp
                else -> e.folder.equals(selectedFilter, ignoreCase = true) ||
                    e.folder.lowercase().startsWith("${selectedFilter.lowercase()}/")
            }
            val queryMatch = q.isEmpty() ||
                e.title.lowercase().contains(q) ||
                e.subtitle.lowercase().contains(q) ||
                e.username.lowercase().contains(q) ||
                e.website.lowercase().contains(q) ||
                e.folder.lowercase().contains(q) ||
                e.extraWebsites.any { it.lowercase().contains(q) }
            filterMatch && queryMatch
        }
        if (selectedFilter == FILTER_ALL) {
            matches.sortedWith(compareBy({ it.folder.isBlank() }, { it.folder.lowercase() }))
        } else matches
    }

    val folderCounts = remember(filtered) { filtered.groupingBy { it.folder }.eachCount() }
    Scaffold(
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                title = {
                    Text(
                        "${filtered.size} ${if (filtered.size == 1) "entry" else "entries"}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1
                    )
                },
                actions = {
                    if (state.isSyncConfigured) {
                        IconButton(onClick = onSyncNow, enabled = !state.isSyncing) {
                            if (state.isSyncing) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    strokeWidth = 2.dp
                                )
                            } else {
                                Icon(
                                    Icons.Default.Sync,
                                    contentDescription = "Sync now",
                                    tint = if (state.syncUnauthorized || state.syncNeedsNewPassword != null) {
                                        PassColors.WarningDark
                                    } else {
                                        MaterialTheme.colorScheme.onSurface
                                    }
                                )
                            }
                        }
                    }
                    IconButton(onClick = onOpenSettings) {
                        Icon(Icons.Default.Settings, contentDescription = "Settings")
                    }
                    IconButton(onClick = onLock) {
                        Icon(Icons.Default.Lock, contentDescription = "Lock vault")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            if (state.syncNeedsNewPassword != null || state.syncUnauthorized || state.syncError != null) {
                Surface(
                    color = if (state.syncUnauthorized) {
                        MaterialTheme.colorScheme.error.copy(alpha = 0.14f)
                    } else {
                        PassColors.WarningDark.copy(alpha = 0.14f)
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onOpenSettings() }
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(12.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            Icons.Default.Warning,
                            contentDescription = null,
                            tint = if (state.syncUnauthorized) MaterialTheme.colorScheme.error else PassColors.WarningDark,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            state.syncError ?: "Sync attention required",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }

            val colors = MaterialTheme.colorScheme
            val field = Modifier.clip(RoundedCornerShape(8.dp))
                .background(colors.surfaceVariant)
                .border(1.dp, colors.outlineVariant, RoundedCornerShape(8.dp))
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                BasicTextField(
                    value = query,
                    onValueChange = { listState.query = it },
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodyMedium.copy(color = colors.onSurface),
                    cursorBrush = SolidColor(colors.primary),
                    modifier = Modifier.weight(1f).then(field).focusRequester(searchFocus)
                        .semantics { contentDescription = "Search vault" },
                    decorationBox = { input ->
                        Row(
                            Modifier.heightIn(min = 48.dp).padding(start = 12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Box(Modifier.weight(1f)) {
                                if (query.isEmpty()) Text(
                                    "Search vault…", style = MaterialTheme.typography.bodyMedium,
                                    color = colors.onSurfaceVariant, maxLines = 1
                                )
                                input()
                            }
                            if (query.isNotEmpty()) IconButton(onClick = { listState.query = "" }) {
                                Icon(Icons.Default.Close, "Clear search", Modifier.size(18.dp))
                            }
                        }
                    }
                )
                Box {
                    IconButton(onClick = { foldersOpen = true }, modifier = field.size(48.dp)) {
                        Icon(Icons.Default.Folder, "Filter by folder or 2FA", Modifier.size(20.dp))
                    }
                    DropdownMenu(expanded = foldersOpen, onDismissRequest = { foldersOpen = false }) {
                        val filters = listOf(FILTER_ALL, FILTER_2FA) + state.folders
                        for (filter in filters) {
                            val label = when (filter) {
                                FILTER_ALL -> "All (${state.entries.size})"
                                FILTER_2FA -> "2FA (${state.entries.count { it.hasTotp }})"
                                else -> filter
                            }
                            DropdownMenuItem(
                                text = { Text(label) },
                                trailingIcon = {
                                    if (filter == selectedFilter) Icon(Icons.Default.Check, "Selected")
                                },
                                onClick = {
                                    listState.filter = filter
                                    foldersOpen = false
                                }
                            )
                        }
                    }
                }
                IconButton(onClick = onCreateEntry, modifier = field.size(48.dp)) {
                    Icon(Icons.Default.Add, "Add entry", Modifier.size(22.dp))
                }
            }
            if (selectedFilter != FILTER_ALL) {
                Row(
                    Modifier.fillMaxWidth().padding(start = 20.dp, end = 12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        if (selectedFilter == FILTER_2FA) "2FA" else selectedFilter,
                        Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis
                    )
                    IconButton(onClick = { listState.filter = FILTER_ALL }) {
                        Icon(Icons.Default.Close, "Clear filter", Modifier.size(18.dp))
                    }
                }
            }

            if (filtered.isEmpty()) {
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        if (state.entries.isEmpty()) "No entries yet. Tap + to add one." else "No matching entries.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                LazyColumn(
                    state = listState.scroll,
                    modifier = Modifier.fillMaxSize().padding(horizontal = 8.dp)
                ) {
                    itemsIndexed(filtered, key = { _, entry -> entry.id }) { index, entry ->
                        val grouped = selectedFilter == FILTER_ALL && entry.folder.isNotBlank()
                        if (grouped && filtered.getOrNull(index - 1)?.folder != entry.folder) {
                            Row(
                                Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp))
                                    .clickable { listState.filter = entry.folder }
                                    .heightIn(min = 48.dp).padding(horizontal = 12.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(Icons.Default.Folder, null, Modifier.size(17.dp))
                                Spacer(Modifier.width(8.dp))
                                Text(entry.folder, Modifier.weight(1f), maxLines = 1,
                                    overflow = TextOverflow.Ellipsis, fontWeight = FontWeight.SemiBold,
                                    style = MaterialTheme.typography.bodyMedium)
                                Text(folderCounts.getValue(entry.folder).toString(),
                                    style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                            }
                        }
                        val selection = Modifier.semantics { this.selected = entry.id == selectedId }
                        val row = if (entry.id == selectedId) selection
                            .background(colors.surfaceContainerHighest, RoundedCornerShape(10.dp))
                            .border(1.dp, colors.outlineVariant, RoundedCornerShape(10.dp))
                        else selection
                        if (selectedFilter == FILTER_2FA) {
                            val totp = remember(entry.id, tick) { onGetTotp(entry.id) }
                            TotpListRow(
                                modifier = row,
                                entry = entry,
                                totp = totp,
                                onClick = { onSelectEntry(entry.id) },
                                onCopy = { code -> onCopyTotp(entry.title, code) }
                            )
                        } else {
                            EntryListRow(
                                modifier = row,
                                grouped = grouped,
                                entry = entry,
                                onClick = { onSelectEntry(entry.id) }
                            )
                        }
                    }
                    item { Spacer(Modifier.height(12.dp)) }
                }
            }
        }
    }
}

@Composable
private fun EntryListRow(
    modifier: Modifier,
    grouped: Boolean,
    entry: EntrySummary,
    onClick: () -> Unit
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
            .padding(start = if (grouped) 24.dp else 10.dp, end = 10.dp, top = 9.dp, bottom = 9.dp)
    ) {
        MonogramBadge(entry.title)
        Spacer(Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                entry.title.ifBlank { "Untitled" },
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            val sub = entry.username.ifBlank { entry.website.ifBlank { entry.subtitle } }
            if (sub.isNotBlank()) {
                Text(
                    sub,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        if (entry.hasTotp) {
            Icon(
                Icons.Default.Key,
                contentDescription = "Has 2FA",
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(16.dp)
            )
        }
    }
}

@Composable
private fun TotpListRow(
    modifier: Modifier,
    entry: EntrySummary,
    totp: TotpCode?,
    onClick: () -> Unit,
    onCopy: (String) -> Unit
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 9.dp)
    ) {
        MonogramBadge(entry.title)
        Spacer(Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                entry.title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (totp != null) {
                val formatted = if (totp.code.length == 6) {
                    "${totp.code.substring(0, 3)} ${totp.code.substring(3)}"
                } else totp.code
                Text(
                    "$formatted  ·  ${totp.remainingSeconds}s",
                    style = MaterialTheme.typography.titleMedium.copy(
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold
                    ),
                    color = MaterialTheme.colorScheme.secondary
                )
            }
        }
        if (totp != null) {
            IconButton(onClick = { onCopy(totp.code) }) {
                Icon(Icons.Default.ContentCopy, contentDescription = "Copy 2FA code")
            }
        }
    }
}

private val wordSeparator = Regex("[^\\p{L}\\p{N}]+")

internal fun entryMonogram(title: String): String {
    val trimmed = title.trim()
    if (trimmed.isEmpty()) return "??"
    val capitals = trimmed.filter { it.isUpperCase() }
    if (capitals.length >= 2) return capitals.take(2)
    val words = trimmed.split(wordSeparator).filter { it.isNotEmpty() }
    if (words.size >= 2) return "${words[0].first()}${words[1].first()}".uppercase()
    if (trimmed.equals("dropbox", ignoreCase = true)) return "DB"
    return trimmed.take(2).uppercase()
}

@Composable
private fun MonogramBadge(title: String) {
    val mono = remember(title) { entryMonogram(title) }
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .size(34.dp)
            .clip(RoundedCornerShape(7.dp))
            .background(MaterialTheme.colorScheme.primary)
    ) {
        Text(
            mono,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onPrimary
        )
    }
}
