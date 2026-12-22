import AppKit
import SwiftUI

struct MainView: View {
    @Bindable var store: VaultStore
    private let settings = AppSettings.shared
    @FocusState private var searchFocused: Bool
    @FocusState private var folderInputFocused: Bool
    @State private var folderDraft = ""
    @State private var renamingFolder: String? = nil
    @State private var creatingSubfolderParent: String? = nil
    @State private var isRootDropTargeted = false
    @State private var entryPendingDelete: VaultEntry? = nil

    var body: some View {
        ZStack(alignment: .bottom) {
            VStack(spacing: 0) {
                topBar

                Rectangle()
                    .fill(Theme.borderSubtle)
                    .frame(height: 1)

                Group {
                    if store.isShowingSettings {
                        SettingsView(store: store)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .background(Theme.bgDetail)
                    } else {
                        HStack(spacing: 0) {
                            sidebar
                                .frame(width: 264)
                                .background(Theme.bgSidebar)

                            Rectangle()
                                .fill(Theme.borderSubtle)
                                .frame(width: 1)

                            detailArea
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                                .background(Theme.bgDetail)
                        }
                    }
                }
            }
            .ignoresSafeArea(.container, edges: .top)

            if let toast = store.toastMessage {
                Text(toast)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Theme.textPrimary)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(Theme.bgSelected)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(Theme.borderSelected, lineWidth: 1)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .padding(.bottom, 18)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.easeOut(duration: 0.18), value: store.toastMessage)
        .animation(.easeOut(duration: 0.18), value: store.isShowingSettings)
        .alert(
            "Delete \"\(entryPendingDelete?.title ?? "")\"?",
            isPresented: Binding(
                get: { entryPendingDelete != nil },
                set: { if !$0 { entryPendingDelete = nil } }
            )
        ) {
            Button("Cancel", role: .cancel) {
                entryPendingDelete = nil
            }
            Button("Delete", role: .destructive) {
                if let entry = entryPendingDelete {
                    store.deleteEntry(id: entry.id)
                }
                entryPendingDelete = nil
            }
        } message: {
            Text("This entry will be removed from your vault.")
        }
    }

    private var topBarStatusText: String {
        if store.isCreating {
            return "New Entry"
        }
        if store.isEditing, let entry = store.selectedEntry {
            return "Editing · \(entry.title)"
        }
        let query = store.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let total = store.entries.count
        if !query.isEmpty {
            return "\(store.filteredEntries.count) of \(total) \(total == 1 ? "entry" : "entries")"
        }
        return "\(total) \(total == 1 ? "entry" : "entries")"
    }

    private var topBar: some View {
        HStack(spacing: 8) {
            if store.isShowingSettings {
                TopBarButton(systemName: "chevron.left", title: "Back", help: "Back (Esc)") {
                    store.isShowingSettings = false
                }
                .keyboardShortcut(.escape, modifiers: [])

                Text("Settings")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(Theme.textPrimary)
            } else {
                Text(topBarStatusText)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Theme.textMuted)
                    .lineLimit(1)
            }

            Spacer(minLength: 16)

            HStack(spacing: 4) {
                if !store.isShowingSettings && !store.isCreating && !store.isEditing,
                   let entry = store.selectedEntry {
                    TopBarButton(systemName: "pencil", title: "Edit", help: "Edit entry") {
                        store.isEditing = true
                    }

                    TopBarButton(systemName: "doc.on.doc", title: "Copy", help: "Copy credentials") {
                        store.copyAllCredentials(entryID: entry.id)
                    }

                    TopBarShareButton(help: "Share credentials") {
                        store.credentialsShareText(entryID: entry.id)
                    }

                    TopBarButton(systemName: "trash", title: "Delete", isDestructive: true, help: "Delete entry") {
                        entryPendingDelete = entry
                    }

                    topBarDivider
                } else if !store.isShowingSettings && (store.isCreating || store.isEditing) {
                    TopBarButton(systemName: "xmark", title: "Cancel", help: "Cancel (Esc)") {
                        store.isEditing = false
                        store.isCreating = false
                    }

                    topBarDivider
                }

                if store.isSyncConfigured {
                    TopBarButton(
                        systemName: store.syncNeedsNewPassword != nil || store.syncUnauthorized
                            ? "exclamationmark.arrow.triangle.2.circlepath"
                            : "arrow.triangle.2.circlepath",
                        isActive: store.isSyncing,
                        isDestructive: store.syncUnauthorized,
                        help: store.syncNeedsNewPassword != nil
                            ? "New master password required — open Settings"
                            : (store.syncUnauthorized
                                ? "Sync token revoked — open Settings"
                                : (store.isSyncing ? "Syncing…" : "Sync Now"))
                    ) {
                        if store.syncNeedsNewPassword != nil || store.syncUnauthorized {
                            store.openSettings()
                        } else {
                            store.syncNow(manual: true)
                        }
                    }
                }

                if store.canUseTouchID {
                    TopBarButton(
                        systemName: "touchid",
                        isActive: store.biometryEnabled,
                        help: store.biometryEnabled ? "Touch ID On (click to disable)" : "Touch ID Off (open settings)"
                    ) {
                        if store.biometryEnabled {
                            store.disableTouchID()
                        } else {
                            store.openSettings()
                        }
                    }
                }

                TopBarButton(
                    systemName: "gearshape",
                    isActive: store.isShowingSettings,
                    help: "Settings (⌘,)"
                ) {
                    if store.isShowingSettings {
                        store.isShowingSettings = false
                    } else {
                        store.openSettings()
                    }
                }

                TopBarButton(systemName: "lock", help: "Lock vault (⌘L)") {
                    store.lock()
                }
            }
        }
        .padding(.leading, 82)
        .padding(.trailing, 12)
        .frame(height: Theme.topBarHeight)
        .frame(maxWidth: .infinity)
        .background {
            Theme.bgSidebar
            WindowDragArea()
        }
    }

    private var topBarDivider: some View {
        Rectangle()
            .fill(Theme.borderSubtle)
            .frame(width: 1, height: 14)
            .padding(.horizontal, 4)
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            // Search bar + folder + add buttons
            HStack(spacing: 6) {
                TextField("Search vault...", text: $store.searchQuery)
                    .textFieldStyle(.plain)
                    .font(.system(size: 13))
                    .foregroundStyle(Theme.textPrimary)
                    .padding(.horizontal, 12)
                    .frame(height: 34)
                    .background(Theme.bgInput)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(Theme.borderInput, lineWidth: 1)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .focused($searchFocused)

                Button {
                    renamingFolder = nil
                    creatingSubfolderParent = nil
                    folderDraft = ""
                    store.isCreatingFolder.toggle()
                    if store.isCreatingFolder {
                        folderInputFocused = true
                    }
                } label: {
                    Image(systemName: "folder.badge.plus")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(store.isCreatingFolder ? Theme.textPrimary : Theme.textSecondary)
                        .frame(width: 34, height: 34)
                        .background(store.isCreatingFolder ? Theme.bgSelected : Theme.bgInput)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(store.isCreatingFolder ? Theme.borderSelected : Theme.borderInput, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .help("New folder (⇧⌘N)")

                Button {
                    store.selectedFolder = nil
                    store.isShowingSettings = false
                    store.isEditing = false
                    store.isCreating = true
                } label: {
                    Image(systemName: "plus")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(Theme.textSecondary)
                        .frame(width: 34, height: 34)
                        .background(Theme.bgInput)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Theme.borderInput, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .help("New entry (⌘N)")
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, (store.isCreatingFolder || renamingFolder != nil || creatingSubfolderParent != nil) ? 8 : 12)

            if store.isCreatingFolder || renamingFolder != nil || creatingSubfolderParent != nil {
                HStack(spacing: 6) {
                    Image(systemName: "folder.fill")
                        .font(.system(size: 10.5))
                        .foregroundStyle(Theme.textMuted)

                    TextField(folderInputPlaceholder, text: $folderDraft)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.textPrimary)
                        .focused($folderInputFocused)
                        .onSubmit {
                            commitFolderInput()
                        }
                        .onExitCommand {
                            cancelFolderInput()
                        }

                    Button {
                        commitFolderInput()
                    } label: {
                        Image(systemName: "checkmark")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(folderDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? Theme.textMuted : Theme.textPrimary)
                            .frame(width: 22, height: 22)
                    }
                    .buttonStyle(.plain)
                    .disabled(folderDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                    Button {
                        cancelFolderInput()
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(Theme.textMuted)
                            .frame(width: 22, height: 22)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 10)
                .frame(height: 30)
                .background(Theme.bgInput)
                .overlay(
                    RoundedRectangle(cornerRadius: 7)
                        .stroke(Theme.borderSelected, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 7))
                .padding(.horizontal, 16)
                .padding(.bottom, 12)
                .onAppear {
                    folderInputFocused = true
                }
            }

            // Hierarchical folder & entry tree
            ScrollView {
                VStack(spacing: 3) {
                    ForEach(store.folderTree) { node in
                        FolderTreeBranchView(
                            node: node,
                            store: store,
                            onCreateEntry: { folderPath in
                                store.selectedFolder = folderPath
                                store.isShowingSettings = false
                                store.isEditing = false
                                store.isCreating = true
                            },
                            onCreateSubfolder: { parentPath in
                                renamingFolder = nil
                                creatingSubfolderParent = parentPath
                                folderDraft = ""
                                store.isCreatingFolder = false
                                folderInputFocused = true
                            },
                            onRenameFolder: { folderPath in
                                creatingSubfolderParent = nil
                                renamingFolder = folderPath
                                folderDraft = folderPath.split(separator: "/").last.map(String.init) ?? folderPath
                                store.isCreatingFolder = false
                                folderInputFocused = true
                            },
                            onCreateRootFolder: {
                                renamingFolder = nil
                                creatingSubfolderParent = nil
                                folderDraft = ""
                                store.isCreatingFolder = true
                                folderInputFocused = true
                            }
                        )
                    }

                    if !store.folderTree.isEmpty && !store.rootEntries.isEmpty {
                        Spacer().frame(height: 6)
                    }

                    ForEach(store.rootEntries, id: \.id) { entry in
                        SidebarEntryItemView(
                            entry: entry,
                            store: store,
                            indent: 0,
                            dropFolder: "",
                            onRequestNewFolder: {
                                renamingFolder = nil
                                creatingSubfolderParent = nil
                                folderDraft = ""
                                store.isCreatingFolder = true
                                folderInputFocused = true
                            }
                        )
                    }

                    if !store.filteredPasskeys.isEmpty {
                        Text("PASSKEYS")
                            .font(.system(size: 10.5, weight: .medium))
                            .tracking(1.2)
                            .foregroundStyle(Theme.textMuted)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 10)
                            .padding(.top, 14)
                            .padding(.bottom, 4)

                        ForEach(store.filteredPasskeys, id: \.id) { pk in
                            HStack(spacing: 10) {
                                RoundedRectangle(cornerRadius: 7)
                                    .fill(Theme.bgSelected)
                                    .frame(width: 34, height: 34)
                                    .overlay {
                                        Image(systemName: "person.badge.key.fill")
                                            .font(.system(size: 13))
                                            .foregroundStyle(Theme.textPrimary)
                                    }

                                VStack(alignment: .leading, spacing: 2) {
                                    Text(pk.rpName)
                                        .font(.system(size: 13, weight: .medium))
                                        .foregroundStyle(Theme.textPrimary)
                                        .lineLimit(1)
                                    Text(pk.userName.isEmpty ? pk.rpId : pk.userName)
                                        .font(.system(size: 11))
                                        .foregroundStyle(Theme.textMuted)
                                        .lineLimit(1)
                                }

                                Spacer(minLength: 0)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .contextMenu {
                                Button("Delete Passkey", role: .destructive) {
                                    store.deletePasskey(id: pk.id)
                                }
                            }
                        }
                    }
                    // Root drop target below list so items/subfolders can be dragged out to top level
                    Group {
                        if isRootDropTargeted {
                            HStack(spacing: 6) {
                                Image(systemName: "tray.and.arrow.down")
                                    .font(.system(size: 11))
                                Text("Drop to move to root")
                                    .font(.system(size: 11.5, weight: .medium))
                            }
                            .foregroundStyle(AppSettings.shared.accentColor)
                            .frame(maxWidth: .infinity)
                            .frame(height: 36)
                            .background(AppSettings.shared.accentColor.opacity(0.08))
                            .overlay(
                                RoundedRectangle(cornerRadius: 8)
                                    .stroke(style: StrokeStyle(lineWidth: 1, dash: [4, 3]))
                                    .foregroundStyle(AppSettings.shared.accentColor.opacity(0.65))
                            )
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                            .padding(.top, 8)
                        } else {
                            Color.clear
                                .frame(maxWidth: .infinity)
                                .frame(minHeight: 72)
                        }
                    }
                    .contentShape(Rectangle())
                    .dropDestination(for: String.self) { items, _ in
                        store.handleDrop(payloads: items, ontoFolder: "")
                    } isTargeted: { targeted in
                        withAnimation(.easeOut(duration: 0.15)) {
                            isRootDropTargeted = targeted
                        }
                    }
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 16)
                .background(ScrollViewIndicatorHider(hidden: settings.hideScrollBars))
            }
            .scrollIndicators(settings.hideScrollBars ? .hidden : .automatic)
        }
    }

    private var folderInputPlaceholder: String {
        if renamingFolder != nil {
            return "Rename folder..."
        }
        if let parent = creatingSubfolderParent {
            let short = parent.split(separator: "/").last.map(String.init) ?? parent
            return "Subfolder in \(short)..."
        }
        return "New folder name..."
    }

    private func commitFolderInput() {
        let trimmed = folderDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if let oldPath = renamingFolder {
            renamingFolder = nil
            folderDraft = ""
            let cleanLeaf = trimmed.replacingOccurrences(of: "/", with: "-")
            let newPath: String
            if let slashIdx = oldPath.lastIndex(of: "/") {
                newPath = "\(oldPath[..<slashIdx])/\(cleanLeaf)"
            } else {
                newPath = cleanLeaf
            }
            store.renameFolder(from: oldPath, to: newPath)
        } else if let parent = creatingSubfolderParent {
            creatingSubfolderParent = nil
            folderDraft = ""
            store.createFolder("\(parent)/\(trimmed)")
        } else {
            folderDraft = ""
            store.createFolder(trimmed)
        }
    }

    private func cancelFolderInput() {
        renamingFolder = nil
        creatingSubfolderParent = nil
        folderDraft = ""
        store.isCreatingFolder = false
    }

    @ViewBuilder
    private var detailArea: some View {
        if store.isCreating {
            EntryEditorView(existing: nil, store: store)
        } else if store.isEditing, let entry = store.selectedEntry {
            EntryEditorView(existing: entry, store: store)
                .id(entry.id)
        } else if let entry = store.selectedEntry {
            EntryDetailView(entry: entry, store: store)
        } else {
            VStack(spacing: 12) {
                if let folder = store.selectedFolder {
                    Image(systemName: "folder")
                        .font(.system(size: 28, weight: .light))
                        .foregroundStyle(Theme.textMuted)
                    Text("Folder \"\(folder)\" is empty")
                        .font(.system(size: 16, weight: .medium))
                        .foregroundStyle(Theme.textSecondary)
                    Button {
                        store.isCreating = true
                    } label: {
                        Text("Add Entry to \(folder)")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(Theme.textOnLight)
                            .padding(.horizontal, 16)
                            .frame(height: 34)
                            .background(Theme.bgButtonPrimary)
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                    .buttonStyle(.plain)
                } else {
                    Text("No entries yet")
                        .font(.system(size: 16, weight: .medium))
                        .foregroundStyle(Theme.textSecondary)
                    Button {
                        store.isCreating = true
                    } label: {
                        Text("Create First Entry")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(Theme.textOnLight)
                            .padding(.horizontal, 16)
                            .frame(height: 34)
                            .background(Theme.bgButtonPrimary)
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }
}

private struct FolderTreeBranchView: View {
    let node: FolderTreeNode
    @Bindable var store: VaultStore
    let onCreateEntry: (String) -> Void
    let onCreateSubfolder: (String) -> Void
    let onRenameFolder: (String) -> Void
    let onCreateRootFolder: () -> Void

    @State private var isHovered = false
    @State private var isDropTargeted = false

    private var isExpanded: Bool {
        store.isFolderExpanded(node.path)
    }

    var body: some View {
        VStack(spacing: 2) {
            // Folder header row
            HStack(spacing: 8) {
                Image(systemName: isExpanded ? "folder.fill" : "folder")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(isDropTargeted ? AppSettings.shared.accentColor : (isExpanded ? Theme.textPrimary : Theme.textSecondary))
                    .frame(width: 16, height: 16)

                Text(node.name)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)

                Spacer(minLength: 4)

                if isHovered {
                    Button {
                        onCreateEntry(node.path)
                    } label: {
                        Image(systemName: "plus")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(Theme.textSecondary)
                            .frame(width: 20, height: 20)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("New entry in \"\(node.name)\"")
                }

                Text("\(node.totalEntryCount)")
                    .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                    .foregroundStyle(Theme.textMuted)
            }
            .padding(.leading, 8 + CGFloat(node.depth) * 14)
            .padding(.trailing, 10)
            .frame(height: 30)
            .background(
                RoundedRectangle(cornerRadius: 8)
                    .fill(isDropTargeted ? AppSettings.shared.accentColor.opacity(0.12) : (isHovered ? Theme.rowHover : Color.clear))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(isDropTargeted ? AppSettings.shared.accentColor.opacity(0.7) : Color.clear, lineWidth: 1.5)
            )
            .contentShape(Rectangle())
            .onHover { isHovered = $0 }
            .onTapGesture {
                withAnimation(.easeOut(duration: 0.16)) {
                    store.toggleFolder(node.path)
                }
            }
            .draggable("folder:\(node.path)") {
                HStack(spacing: 6) {
                    Image(systemName: "folder.fill")
                        .font(.system(size: 12))
                    Text(node.name)
                        .font(.system(size: 12.5, weight: .semibold))
                }
                .foregroundStyle(Theme.textPrimary)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Theme.bgSelected)
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(Theme.borderSelected, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            .dropDestination(for: String.self) { items, _ in
                store.handleDrop(payloads: items, ontoFolder: node.path)
            } isTargeted: { targeted in
                withAnimation(.easeOut(duration: 0.15)) {
                    isDropTargeted = targeted
                }
            }
            .contextMenu {
                Button {
                    onCreateEntry(node.path)
                } label: {
                    Label("New Entry Here", systemImage: "plus")
                }

                Button {
                    onCreateSubfolder(node.path)
                } label: {
                    Label("New Subfolder…", systemImage: "folder.badge.plus")
                }

                Button {
                    onRenameFolder(node.path)
                } label: {
                    Label("Rename Folder…", systemImage: "pencil")
                }

                if node.depth > 0 {
                    Button {
                        store.moveFolder(node.path, intoParent: "")
                    } label: {
                        Label("Move to Root", systemImage: "arrow.up.left")
                    }
                }

                Divider()

                Button(role: .destructive) {
                    store.deleteFolder(node.path)
                } label: {
                    Label("Delete Folder", systemImage: "trash")
                }
            }

            if isExpanded {
                ForEach(node.children) { child in
                    FolderTreeBranchView(
                        node: child,
                        store: store,
                        onCreateEntry: onCreateEntry,
                        onCreateSubfolder: onCreateSubfolder,
                        onRenameFolder: onRenameFolder,
                        onCreateRootFolder: onCreateRootFolder
                    )
                }

                ForEach(node.entries, id: \.id) { entry in
                    SidebarEntryItemView(
                        entry: entry,
                        store: store,
                        indent: CGFloat(node.depth + 1) * 14,
                        dropFolder: node.path,
                        onRequestNewFolder: onCreateRootFolder
                    )
                }

                if node.children.isEmpty && node.entries.isEmpty {
                    Button {
                        onCreateEntry(node.path)
                    } label: {
                        HStack(spacing: 5) {
                            Text("Empty")
                                .foregroundStyle(Theme.textMuted)
                            Text("·")
                                .foregroundStyle(Theme.textMuted.opacity(0.6))
                            Text("Add entry")
                                .foregroundStyle(Theme.textSecondary)
                            Spacer()
                        }
                        .font(.system(size: 11.5))
                        .padding(.leading, 26 + CGFloat(node.depth) * 14)
                        .padding(.vertical, 6)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .dropDestination(for: String.self) { items, _ in
                        store.handleDrop(payloads: items, ontoFolder: node.path)
                    }
                }
            }
        }
    }
}

private struct SidebarEntryItemView: View {
    let entry: EntrySummary
    @Bindable var store: VaultStore
    let indent: CGFloat
    let dropFolder: String
    let onRequestNewFolder: () -> Void

    @State private var isDropTargeted = false

    private var isSelected: Bool {
        !store.isCreating && !store.isShowingSettings && store.selectedEntryID == entry.id
    }

    var body: some View {
        SidebarRow(entry: entry, isSelected: isSelected, indent: indent, isDropTargeted: isDropTargeted)
            .onTapGesture {
                store.isShowingSettings = false
                store.isCreating = false
                store.isEditing = false
                store.selectedEntryID = entry.id
            }
            .draggable("entry:\(entry.id)") {
                HStack(spacing: 8) {
                    RoundedRectangle(cornerRadius: 6)
                        .fill(Theme.badgeFill)
                        .frame(width: 24, height: 24)
                        .overlay {
                            Text(EntryFormatters.monogram(for: entry.title))
                                .font(.system(size: 10, weight: .bold))
                                .foregroundStyle(Theme.badgeText)
                        }
                    Text(entry.title)
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(Theme.textPrimary)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Theme.bgSelected)
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(Theme.borderSelected, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            .dropDestination(for: String.self) { items, _ in
                store.handleDrop(payloads: items, ontoFolder: dropFolder)
            } isTargeted: { targeted in
                withAnimation(.easeOut(duration: 0.15)) {
                    isDropTargeted = targeted
                }
            }
            .contextMenu {
                Menu("Move to Folder") {
                    if !entry.folder.isEmpty {
                        Button("Root (No Folder)") {
                            store.moveEntry(id: entry.id, toFolder: "")
                        }
                        Divider()
                    }
                    ForEach(store.folders, id: \.self) { folder in
                        let isCurrent = entry.folder.caseInsensitiveCompare(folder) == .orderedSame
                        Button {
                            store.moveEntry(id: entry.id, toFolder: folder)
                        } label: {
                            if isCurrent {
                                Label(folder, systemImage: "checkmark")
                            } else {
                                Text(folder)
                            }
                        }
                        .disabled(isCurrent)
                    }
                    if !store.folders.isEmpty {
                        Divider()
                    }
                    Button {
                        onRequestNewFolder()
                    } label: {
                        Label("New Folder…", systemImage: "folder.badge.plus")
                    }
                }

                Button {
                    store.selectedEntryID = entry.id
                    store.isShowingSettings = false
                    store.isCreating = false
                    store.isEditing = true
                } label: {
                    Label("Edit Entry", systemImage: "pencil")
                }

                Divider()

                Button(role: .destructive) {
                    store.deleteEntry(id: entry.id)
                } label: {
                    Label("Delete Entry", systemImage: "trash")
                }
            }
    }
}

private struct SidebarRow: View {
    let entry: EntrySummary
    let isSelected: Bool
    var indent: CGFloat = 0
    var isDropTargeted: Bool = false
    @State private var isHovered = false

    var body: some View {
        HStack(spacing: 11) {
            RoundedRectangle(cornerRadius: 7)
                .fill(Theme.badgeFill)
                .frame(width: indent > 0 ? 30 : 34, height: indent > 0 ? 30 : 34)
                .overlay {
                    Text(EntryFormatters.monogram(for: entry.title))
                        .font(.system(size: indent > 0 ? 11 : 12, weight: .bold))
                        .foregroundStyle(Theme.badgeText)
                }

            VStack(alignment: .leading, spacing: 2) {
                Text(entry.title)
                    .font(.system(size: 13.5, weight: .medium))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)
                Text(entry.username.isEmpty ? entry.subtitle : entry.username)
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.textMuted)
                    .lineLimit(1)
            }

            Spacer(minLength: 0)
        }
        .padding(.leading, 10 + indent)
        .padding(.trailing, 10)
        .padding(.vertical, indent > 0 ? 7 : 9)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(isSelected ? Theme.bgSelected : (isHovered ? Theme.rowHover : Color.clear))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(
                    isDropTargeted
                        ? AppSettings.shared.accentColor.opacity(0.6)
                        : (isSelected ? Theme.borderSelected : Color.clear),
                    lineWidth: isDropTargeted ? 1.5 : 1
                )
        )
        .contentShape(Rectangle())
        .onHover { isHovered = $0 }
    }
}

private struct TopBarButton: View {
    let systemName: String
    var title: String? = nil
    var isActive: Bool = false
    var isDestructive: Bool = false
    let help: String
    let action: () -> Void

    @State private var isHovered = false

    private var foreground: Color {
        if isDestructive && isHovered {
            return Theme.danger
        }
        if isActive || isHovered {
            return Theme.textPrimary
        }
        return Theme.textSecondary
    }

    private var background: Color {
        if isDestructive && isHovered {
            return Theme.danger.opacity(0.12)
        }
        if isActive {
            return Theme.bgSelected
        }
        if isHovered {
            return Color.primary.opacity(0.08)
        }
        return Color.clear
    }

    var body: some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: systemName)
                    .font(.system(size: 11.5, weight: .medium))
                    .frame(width: 14, height: 14)
                if let title {
                    Text(title)
                        .font(.system(size: 12, weight: .medium))
                }
            }
            .foregroundStyle(foreground)
            .padding(.horizontal, title == nil ? 0 : 9)
            .frame(minWidth: title == nil ? 28 : nil)
            .frame(height: 26)
            .background(
                RoundedRectangle(cornerRadius: 6)
                    .fill(background)
            )
            .contentShape(RoundedRectangle(cornerRadius: 6))
            .animation(.easeOut(duration: 0.15), value: isHovered)
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        .help(help)
    }
}

private struct TopBarShareButton: View {
    let help: String
    let makeShareText: () -> String?

    @State private var isHovered = false
    @State private var anchorView: NSView?

    var body: some View {
        Button {
            guard let text = makeShareText(), let view = anchorView else { return }
            let picker = NSSharingServicePicker(items: [text])
            picker.show(relativeTo: view.bounds, of: view, preferredEdge: .minY)
        } label: {
            HStack(spacing: 5) {
                Image(systemName: "square.and.arrow.up")
                    .font(.system(size: 11.5, weight: .medium))
                    .frame(width: 14, height: 14)
                Text("Share")
                    .font(.system(size: 12, weight: .medium))
            }
            .foregroundStyle(isHovered ? Theme.textPrimary : Theme.textSecondary)
            .padding(.horizontal, 9)
            .frame(height: 26)
            .background(
                RoundedRectangle(cornerRadius: 6)
                    .fill(isHovered ? Color.primary.opacity(0.08) : Color.clear)
            )
            .contentShape(RoundedRectangle(cornerRadius: 6))
            .animation(.easeOut(duration: 0.15), value: isHovered)
        }
        .buttonStyle(.plain)
        .background(AnchorNSViewReader(nsView: $anchorView))
        .onHover { isHovered = $0 }
        .help(help)
    }
}

private struct AnchorNSViewReader: NSViewRepresentable {
    @Binding var nsView: NSView?

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        DispatchQueue.main.async {
            nsView = view
        }
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {}
}

private struct WindowDragArea: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView {
        DraggableNSView()
    }

    func updateNSView(_ nsView: NSView, context: Context) {}

    private final class DraggableNSView: NSView {
        override var mouseDownCanMoveWindow: Bool { true }

        override func mouseDown(with event: NSEvent) {
            if event.clickCount == 2 {
                window?.performZoom(nil)
            } else {
                window?.performDrag(with: event)
            }
        }
    }
}
