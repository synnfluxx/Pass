import SwiftUI

struct MainView: View {
    @Bindable var store: VaultStore
    @FocusState private var searchFocused: Bool
    @FocusState private var folderInputFocused: Bool
    @State private var folderDraft = ""
    @State private var renamingFolder: String? = nil
    @State private var creatingSubfolderParent: String? = nil
    @State private var isRootDropTargeted = false

    var body: some View {
        ZStack(alignment: .bottom) {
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
                            .ignoresSafeArea()

                        detailArea
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .background(Theme.bgDetail)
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
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            // Space for macOS traffic lights
            Spacer()
                .frame(height: 56)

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
            }

            // Bottom subtle toolbar (Touch ID toggle + Lock)
            Rectangle()
                .fill(Theme.borderSubtle)
                .frame(height: 1)

            HStack(spacing: 12) {
                if store.canUseTouchID {
                    Button {
                        store.toggleTouchID()
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "touchid")
                                .font(.system(size: 12))
                            Text(store.biometryEnabled ? "Touch ID On" : "Touch ID Off")
                                .font(.system(size: 11))
                        }
                        .foregroundStyle(store.biometryEnabled ? Theme.textSecondary : Theme.textMuted)
                    }
                    .buttonStyle(.plain)
                }

                Spacer()

                Button {
                    if store.isShowingSettings {
                        store.isShowingSettings = false
                    } else {
                        store.openSettings()
                    }
                } label: {
                    Image(systemName: "gearshape")
                        .font(.system(size: 12))
                        .foregroundStyle(store.isShowingSettings ? Theme.textPrimary : Theme.textMuted)
                }
                .buttonStyle(.plain)
                .help("Settings (⌘,)")

                Button {
                    store.lock()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "lock")
                            .font(.system(size: 11))
                        Text("Lock")
                            .font(.system(size: 11))
                    }
                    .foregroundStyle(Theme.textMuted)
                }
                .buttonStyle(.plain)
                .help("Lock vault (⌘L)")
            }
            .padding(.horizontal, 16)
            .frame(height: 36)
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
    let entry: VaultEntry
    @Bindable var store: VaultStore
    let indent: CGFloat
    let dropFolder: String
    let onRequestNewFolder: () -> Void

    @State private var isDropTargeted = false

    private var isSelected: Bool {
        !store.isCreating && !store.isShowingSettings && store.selectedEntry?.id == entry.id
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
                            store.moveEntry(entry, toFolder: "")
                        }
                        Divider()
                    }
                    ForEach(store.folders, id: \.self) { folder in
                        let isCurrent = entry.folder.caseInsensitiveCompare(folder) == .orderedSame
                        Button {
                            store.moveEntry(entry, toFolder: folder)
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
    let entry: VaultEntry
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
                Text(entry.subtitle.isEmpty ? entry.username : entry.subtitle)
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
