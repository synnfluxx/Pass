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
    @State private var website: String
    @State private var totpSecret: String
    @State private var notes: String
    @State private var revealPassword = false
    @State private var strength: PasswordStrength

    init(existing: VaultEntry?, store: VaultStore) {
        self.existing = existing
        self.store = store
        let initialPassword = existing?.password ?? ""
        _title = State(initialValue: existing?.title ?? "")
        _subtitle = State(initialValue: existing?.subtitle ?? "")
        _category = State(initialValue: existing?.category ?? "DEVELOPER TOOL")
        _folder = State(initialValue: existing?.folder ?? store.selectedFolder ?? "")
        _username = State(initialValue: existing?.username ?? "")
        _password = State(initialValue: initialPassword)
        _website = State(initialValue: existing?.website ?? "")
        _totpSecret = State(initialValue: existing?.totpSecret ?? "")
        _notes = State(initialValue: existing?.notes ?? "")
        _strength = State(initialValue: evaluatePasswordStrength(password: initialPassword))
    }

    var body: some View {
        VStack(spacing: 0) {
            Color.clear
                .frame(height: 28)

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
                    editorField("LABEL / SUBTITLE", text: $subtitle, placeholder: "design-team")
                }

                HStack(spacing: 16) {
                    editorField("CATEGORY", text: $category, placeholder: "DEVELOPER TOOL")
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

                editorField("USERNAME", text: $username, placeholder: "framer_user", mono: true)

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

                editorField("WEBSITE", text: $website, placeholder: "framer.com", mono: true)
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
                }
                .padding(.top, 12)
            }
            .padding(.horizontal, 52)
            .padding(.top, 20)
            .padding(.bottom, 44)
            }
        }
        .background(Theme.bgDetail)
        .onChange(of: password) { _, newPass in
            strength = evaluatePasswordStrength(password: newPass)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willResignActiveNotification)) { _ in
            if settings.hidePasswordInBackground {
                revealPassword = false
            }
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

    private func save() {
        let draft = EntryDraft(
            title: title,
            subtitle: subtitle,
            category: category,
            folder: folder,
            username: username,
            password: password,
            website: website,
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
