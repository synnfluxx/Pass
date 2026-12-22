import SwiftUI

struct EntryEditorView: View {
    let existing: VaultEntry?
    let store: VaultStore
    private let settings = AppSettings.shared

    @State private var title: String
    @State private var subtitle: String
    @State private var category: String
    @State private var folder: String
    @State private var username: String
    @State private var password: String
    @State private var websites: [String]
    @State private var totpSecret: String
    @State private var notes: String
    @State private var revealPassword = false
    @State private var strength: PasswordStrength
    @State private var matchingExistingEntry: EntrySummary? = nil
    @State private var matchLookupTask: Task<Void, Never>? = nil

    init(existing: VaultEntry?, store: VaultStore) {
        self.existing = existing
        self.store = store
        let initialPassword = existing?.password ?? ""
        _title = State(initialValue: existing?.title ?? "")
        _subtitle = State(initialValue: existing?.subtitle ?? "")
        _category = State(initialValue: existing?.category ?? "")
        _folder = State(initialValue: existing?.folder ?? store.selectedFolder ?? "")
        _username = State(initialValue: existing?.username ?? "")
        _password = State(initialValue: initialPassword)
        let initialSites: [String]
        if let existing {
            let combined = ([existing.website] + existing.extraWebsites)
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            initialSites = combined.isEmpty ? [""] : combined
        } else {
            initialSites = [""]
        }
        _websites = State(initialValue: initialSites)
        _totpSecret = State(initialValue: existing?.totpSecret ?? "")
        _notes = State(initialValue: existing?.notes ?? "")
        _strength = State(initialValue: evaluatePasswordStrength(password: initialPassword))
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                HStack {
                    Text(existing == nil ? "New Entry" : "Edit Entry")
                        .font(.system(size: 26, weight: .semibold))
                        .foregroundStyle(Theme.textPrimary)
                    Spacer()
                }
                .padding(.bottom, 8)

                HStack(spacing: 16) {
                    editorField("TITLE", text: $title, placeholder: "Framer")
                    editorField("FOLDER", text: $folder, placeholder: "Work / Personal")
                }

                if !store.folders.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(store.folders, id: \.self) { existingFolder in
                                let active = folder.caseInsensitiveCompare(existingFolder) == .orderedSame
                                Button {
                                    folder = active ? "" : existingFolder
                                } label: {
                                    HStack(spacing: 4) {
                                        Image(systemName: "folder.fill")
                                            .font(.system(size: 9.5))
                                        Text(existingFolder)
                                            .font(.system(size: 11))
                                    }
                                    .foregroundStyle(active ? Theme.textOnLight : Theme.textSecondary)
                                    .padding(.horizontal, 9)
                                    .frame(height: 24)
                                    .background(active ? Theme.bgButtonPrimary : Theme.bgInput)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 6)
                                            .stroke(active ? Color.clear : Theme.borderInput, lineWidth: 1)
                                    )
                                    .clipShape(RoundedRectangle(cornerRadius: 6))
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                    .padding(.top, -12)
                }

                editorField(
                    "USERNAME / EMAIL / PHONE",
                    text: $username,
                    placeholder: "name@example.com, +7 999 123-45-67, or username",
                    mono: true
                )

                if !store.frequentUsernames.isEmpty {
                    let typed = username.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    let suggestions = store.frequentUsernames.filter { candidate in
                        typed.isEmpty || candidate.lowercased().contains(typed) || candidate.lowercased() == typed
                    }
                    let displayed = suggestions.isEmpty ? store.frequentUsernames : suggestions

                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(displayed, id: \.self) { candidate in
                                let active = username.trimmingCharacters(in: .whitespacesAndNewlines)
                                    .caseInsensitiveCompare(candidate) == .orderedSame
                                let kind = VaultStore.identifierKind(for: candidate)
                                Button {
                                    username = candidate
                                } label: {
                                    HStack(spacing: 5) {
                                        Image(systemName: kind.icon)
                                            .font(.system(size: 9.5))
                                        Text(candidate)
                                            .font(.system(size: 11, design: .monospaced))
                                            .lineLimit(1)
                                    }
                                    .foregroundStyle(active ? Theme.textOnLight : Theme.textSecondary)
                                    .padding(.horizontal, 9)
                                    .frame(height: 24)
                                    .background(active ? Theme.bgButtonPrimary : Theme.bgInput)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 6)
                                            .stroke(active ? Color.clear : Theme.borderInput, lineWidth: 1)
                                    )
                                    .clipShape(RoundedRectangle(cornerRadius: 6))
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                    .padding(.top, -12)
                }

                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("PASSWORD")
                            .font(.system(size: 11, weight: .medium))
                            .tracking(1.3)
                            .foregroundStyle(Theme.textMuted)
                        Spacer()
                        Button {
                            let safeLength = UInt32(max(6, min(128, settings.defaultPasswordLength)))
                            password = generateSecurePassword(
                                options: PasswordOptions(
                                    length: safeLength,
                                    uppercase: true,
                                    lowercase: true,
                                    digits: true,
                                    symbols: settings.defaultIncludeSymbols
                                )
                            )
                            revealPassword = true
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: "wand.and.stars")
                                Text("Generate")
                            }
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(Theme.textSecondary)
                        }
                        .buttonStyle(.plain)
                    }

                    HStack(spacing: 8) {
                        Group {
                            if revealPassword {
                                TextField("Password", text: $password)
                            } else {
                                SecureField("Password", text: $password)
                            }
                        }
                        .textFieldStyle(.plain)
                        .font(.system(size: 14, design: .monospaced))
                        .foregroundStyle(Theme.textPrimary)

                        Button {
                            revealPassword.toggle()
                        } label: {
                            Image(systemName: revealPassword ? "eye.slash" : "eye")
                                .foregroundStyle(Theme.textSecondary)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .background(Theme.bgInput)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(Theme.borderInput, lineWidth: 1)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 8))

                    if revealPassword && !password.isEmpty {
                        Text(
                            EntryFormatters.highlightedPassword(
                                password,
                                accent: settings.accentColor,
                                highlightDigits: settings.highlightPasswordDigits
                            )
                        )
                        .font(.system(size: 13, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(.top, 2)
                    }

                    HStack(spacing: 12) {
                        GeometryReader { geo in
                            ZStack(alignment: .leading) {
                                Rectangle().fill(Theme.progressTrack).frame(height: 2)
                                Rectangle()
                                    .fill(Theme.securityColor(for: strength.score))
                                    .frame(width: geo.size.width * (CGFloat(strength.score) / 100.0), height: 2)
                                    .animation(.easeInOut(duration: 0.2), value: strength.score)
                            }
                            .frame(maxHeight: .infinity, alignment: .center)
                        }
                        .frame(height: 12)

                        Text("\(strength.score)% \(strength.label)")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(Theme.securityColor(for: strength.score))
                    }
                }

                if existing == nil, let match = matchingExistingEntry {
                    let existingSites = Set(
                        ([match.website] + match.extraWebsites)
                            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                            .filter { !$0.isEmpty }
                    )
                    let newSites = websites
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                        .filter { !$0.isEmpty && !existingSites.contains($0.lowercased()) }

                    HStack(alignment: .center, spacing: 12) {
                        Image(systemName: "link.badge.plus")
                            .font(.system(size: 16, weight: .medium))
                            .foregroundStyle(settings.accentColor)

                        VStack(alignment: .leading, spacing: 3) {
                            Text("Password already exists in \"\(match.title)\"")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(Theme.textPrimary)
                            Text(
                                newSites.isEmpty
                                    ? "Enter a new website below to attach it to \"\(match.title)\", or open the existing entry."
                                    : "Add \(newSites.joined(separator: ", ")) to \"\(match.title)\" instead of creating a duplicate."
                            )
                            .font(.system(size: 11.5))
                            .foregroundStyle(Theme.textSecondary)
                        }

                        Spacer(minLength: 8)

                        if !newSites.isEmpty {
                            Button {
                                store.addWebsites(newSites, to: match)
                            } label: {
                                Text("Add Link")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(Theme.textOnLight)
                                    .padding(.horizontal, 12)
                                    .frame(height: 30)
                                    .background(Theme.bgButtonPrimary)
                                    .clipShape(RoundedRectangle(cornerRadius: 7))
                            }
                            .buttonStyle(.plain)
                        } else {
                            Button {
                                store.isCreating = false
                                store.isEditing = false
                                store.selectedEntryID = match.id
                            } label: {
                                Text("Open")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(Theme.textPrimary)
                                    .padding(.horizontal, 12)
                                    .frame(height: 30)
                                    .background(Theme.bgInput)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 7)
                                            .stroke(Theme.borderInput, lineWidth: 1)
                                    )
                                    .clipShape(RoundedRectangle(cornerRadius: 7))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(12)
                    .background(Theme.bgSelected)
                    .overlay(
                        RoundedRectangle(cornerRadius: 10)
                            .stroke(settings.accentColor.opacity(0.45), lineWidth: 1)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                }

                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text(websites.count > 1 ? "WEBSITES" : "WEBSITE")
                            .font(.system(size: 11, weight: .medium))
                            .tracking(1.3)
                            .foregroundStyle(Theme.textMuted)
                        Spacer()
                        Button {
                            websites.append("")
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: "plus")
                                    .font(.system(size: 10, weight: .semibold))
                                Text("Add Website")
                                    .font(.system(size: 11.5, weight: .medium))
                            }
                            .foregroundStyle(Theme.textSecondary)
                        }
                        .buttonStyle(.plain)
                    }

                    ForEach(websites.indices, id: \.self) { idx in
                        HStack(spacing: 8) {
                            TextField(
                                idx == 0 ? "framer.com" : "app.framer.com",
                                text: Binding(
                                    get: { idx < websites.count ? websites[idx] : "" },
                                    set: { newVal in
                                        if idx < websites.count {
                                            websites[idx] = newVal
                                        }
                                    }
                                )
                            )
                            .textFieldStyle(.plain)
                            .font(.system(size: 14, design: .monospaced))
                            .foregroundStyle(Theme.textPrimary)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 10)
                            .background(Theme.bgInput)
                            .overlay(
                                RoundedRectangle(cornerRadius: 8)
                                    .stroke(Theme.borderInput, lineWidth: 1)
                            )
                            .clipShape(RoundedRectangle(cornerRadius: 8))

                            if websites.count > 1 {
                                Button {
                                    websites.remove(at: idx)
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 11, weight: .medium))
                                        .foregroundStyle(Theme.textMuted)
                                        .frame(width: 28, height: 28)
                                        .background(Theme.bgInput)
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 7)
                                                .stroke(Theme.borderInput, lineWidth: 1)
                                        )
                                        .clipShape(RoundedRectangle(cornerRadius: 7))
                                }
                                .buttonStyle(.plain)
                                .help("Remove website")
                            }
                        }
                    }
                }
                editorField("2FA SECRET (BASE32 OR OTPAUTH://)", text: $totpSecret, placeholder: "JBSWY3DPEHPK3PXP", mono: true)

                VStack(alignment: .leading, spacing: 8) {
                    Text("NOTES")
                        .font(.system(size: 11, weight: .medium))
                        .tracking(1.3)
                        .foregroundStyle(Theme.textMuted)
                    TextField("Optional notes", text: $notes, axis: .vertical)
                        .textFieldStyle(.plain)
                        .lineLimit(2...5)
                        .font(.system(size: 14))
                        .foregroundStyle(Theme.textPrimary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 10)
                        .background(Theme.bgInput)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Theme.borderInput, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
            }
            .padding(.horizontal, 52)
            .padding(.top, 20)
            .padding(.bottom, 32)
            .background(ScrollViewIndicatorHider(hidden: settings.hideScrollBars))
            }
            .scrollIndicators(settings.hideScrollBars ? .hidden : .automatic)

            // Bottom pinned actions
            HStack(spacing: 12) {
                Button(action: save) {
                    Text(existing == nil ? "Create Entry" : "Save Changes")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(Theme.textOnLight)
                        .padding(.horizontal, 20)
                        .frame(height: 36)
                        .background(Theme.bgButtonPrimary)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .disabled(title.trimmingCharacters(in: .whitespaces).isEmpty)

                Button {
                    store.isEditing = false
                    store.isCreating = false
                } label: {
                    Text("Cancel")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(Theme.textSecondary)
                        .padding(.horizontal, 16)
                        .frame(height: 36)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Theme.borderInput, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .keyboardShortcut(.escape, modifiers: [])

                Spacer()
            }
            .padding(.horizontal, 52)
            .padding(.top, 16)
            .padding(.bottom, 20)
        }
        .background(Theme.bgDetail)
        .onChange(of: password) { _, newPass in
            strength = evaluatePasswordStrength(password: newPass)
            scheduleDuplicateLookup()
        }
        .onChange(of: username) { _, _ in
            scheduleDuplicateLookup()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willResignActiveNotification)) { _ in
            if settings.hidePasswordInBackground {
                revealPassword = false
            }
        }
        .onDisappear {
            matchLookupTask?.cancel()
            matchLookupTask = nil
            matchingExistingEntry = nil
            password = ""
            totpSecret = ""
            notes = ""
            revealPassword = false
        }
    }

    private func editorField(
        _ label: String,
        text: Binding<String>,
        placeholder: String,
        mono: Bool = false
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(label)
                .font(.system(size: 11, weight: .medium))
                .tracking(1.3)
                .foregroundStyle(Theme.textMuted)

            TextField(placeholder, text: text)
                .textFieldStyle(.plain)
                .font(mono ? .system(size: 14, design: .monospaced) : .system(size: 14))
                .foregroundStyle(Theme.textPrimary)
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .background(Theme.bgInput)
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(Theme.borderInput, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 8))
        }
    }

    private func scheduleDuplicateLookup() {
        matchLookupTask?.cancel()
        guard existing == nil, !password.isEmpty else {
            matchingExistingEntry = nil
            return
        }
        let userSnapshot = username
        let passSnapshot = password
        matchLookupTask = Task {
            try? await Task.sleep(for: .milliseconds(250))
            guard !Task.isCancelled else { return }
            let found = store.findMatchingEntry(
                username: userSnapshot,
                password: passSnapshot,
                excludingID: nil
            )
            guard !Task.isCancelled else { return }
            matchingExistingEntry = found
        }
    }

    private func save() {
        let cleanedSites = websites
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let primarySite = cleanedSites.first ?? ""
        let extraSites = Array(cleanedSites.dropFirst())

        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let draft = EntryDraft(
            title: title,
            subtitle: trimmedUser.isEmpty ? subtitle : "",
            category: category,
            folder: folder,
            username: username,
            password: password,
            website: primarySite,
            extraWebsites: extraSites,
            totpSecret: totpSecret,
            notes: notes
        )
        if let existing {
            store.updateEntry(id: existing.id, draft: draft)
        } else {
            store.addEntry(draft)
        }
    }
}
