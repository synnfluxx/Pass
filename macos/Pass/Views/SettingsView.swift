import SwiftUI

struct SettingsView: View {
    @Bindable var settings = AppSettings.shared
    @Bindable var store: VaultStore

    @State private var showTouchIDConfirm = false
    @State private var touchIDPassword = ""
    @State private var touchIDError: String?
    @State private var isEnablingTouchID = false

    @State private var showPasswordChange = false
    @State private var currentPassword = ""
    @State private var newPassword = ""
    @State private var confirmNewPassword = ""
    @State private var passwordChangeError: String?
    @State private var isChangingPassword = false

    @State private var showJsonExportPrompt = false
    @State private var exportPassword = ""
    @State private var exportError: String?
    @State private var pendingRestoreBytes: Data? = nil
    @State private var restorePassword = ""
    @State private var restoreStatusMessage: String? = nil
    @State private var restoreIsError = false
    @State private var isRestoringBackup = false
    @State private var importStatusMessage: String?
    @State private var importIsError = false

    @State private var syncURLDraft = AppSettings.shared.syncServerURL
    @State private var syncTokenDraft = ""
    @State private var syncConfigError: String?
    @State private var syncRotationPassword = ""
    @State private var syncRotationError: String?
    @State private var isCompletingRotation = false

    private let clipboardOptions: [(label: String, value: Int)] = [
        ("10s", 10),
        ("20s", 20),
        ("30s", 30),
        ("60s", 60),
        ("2m", 120),
        ("Never", 0),
    ]

    private let autoLockOptions: [(label: String, value: Int)] = [
        ("1m", 1),
        ("5m", 5),
        ("10m", 10),
        ("30m", 30),
        ("Never", 0),
    ]

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 32) {
                // Header
                HStack(alignment: .center, spacing: 12) {
                    Text("Settings")
                        .font(.system(size: 30, weight: .semibold))
                        .foregroundStyle(Theme.textPrimary)

                    Spacer()
                }

                // SYNC
                section("SYNC") {
                    syncSectionContent
                }

                // CLIPBOARD
                section("CLIPBOARD") {
                    toggleRow(
                        title: "Secure Copy",
                        subtitle: "Hide copied passwords from clipboard history & Handoff, and auto-clear",
                        isOn: $settings.secureCopyEnabled
                    )

                    if settings.secureCopyEnabled {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Clear clipboard after")
                                .font(.system(size: 13))
                                .foregroundStyle(Theme.textSecondary)

                            HStack(spacing: 8) {
                                ForEach(clipboardOptions, id: \.value) { opt in
                                    optionChip(
                                        title: opt.label,
                                        selected: settings.clipboardClearSeconds == opt.value
                                    ) {
                                        settings.clipboardClearSeconds = opt.value
                                    }
                                }
                            }
                        }
                        .padding(.top, 4)
                    }
                }

                // SHORTCUTS
                section("SHORTCUTS") {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Global quick-access popover shortcut")
                            .font(.system(size: 13))
                            .foregroundStyle(Theme.textSecondary)

                        HStack(spacing: 8) {
                            ForEach(HotkeyPreset.allCases) { preset in
                                optionChip(
                                    title: preset.label,
                                    selected: settings.hotkeyPreset == preset
                                ) {
                                    settings.hotkeyPreset = preset
                                }
                            }
                        }
                    }
                }

                // APPEARANCE
                section("APPEARANCE") {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Theme")
                            .font(.system(size: 13))
                            .foregroundStyle(Theme.textSecondary)

                        HStack(spacing: 8) {
                            ForEach(ThemeMode.allCases) { mode in
                                optionChip(
                                    title: mode.label,
                                    selected: settings.themeMode == mode
                                ) {
                                    settings.themeMode = mode
                                }
                            }
                        }
                    }

                    VStack(alignment: .leading, spacing: 12) {
                        Text("Accent color")
                            .font(.system(size: 13))
                            .foregroundStyle(Theme.textSecondary)

                        HStack(spacing: 10) {
                            ForEach(AccentPreset.allCases) { preset in
                                let selected = settings.accentPreset == preset
                                Button {
                                    settings.accentPreset = preset
                                } label: {
                                    VStack(spacing: 6) {
                                        Circle()
                                            .fill(preset.color)
                                            .frame(width: 24, height: 24)
                                            .overlay(
                                                Circle()
                                                    .stroke(Theme.textPrimary, lineWidth: selected ? 2 : 0)
                                                    .padding(-3)
                                            )
                                        Text(preset.label)
                                            .font(.system(size: 10.5))
                                            .foregroundStyle(selected ? Theme.textPrimary : Theme.textMuted)
                                    }
                                    .frame(width: 46)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    toggleRow(
                        title: "Hide scroll bars",
                        subtitle: "Hide scroll bar indicators across all lists and views",
                        isOn: $settings.hideScrollBars
                    )

                    toggleRow(
                        title: "Highlight digits in passwords",
                        subtitle: "Color numbers with your accent color to distinguish 0/O and 1/l",
                        isOn: $settings.highlightPasswordDigits
                    )

                    HStack {
                        Text("Preview:")
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.textMuted)
                        Text(
                            EntryFormatters.highlightedPassword(
                                "Fr!84wX#pL20qM9vN5kT",
                                accent: settings.accentColor,
                                highlightDigits: settings.highlightPasswordDigits
                            )
                        )
                        .font(.system(size: 14, design: .monospaced))
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(Theme.bgInput)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(Theme.borderSubtle, lineWidth: 1)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                }

                // SECURITY
                section("SECURITY") {
                    if store.canUseTouchID {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Touch ID Unlock")
                                        .font(.system(size: 13.5, weight: .medium))
                                        .foregroundStyle(Theme.textPrimary)
                                    Text(
                                        store.biometryEnabled
                                            ? (store.biometryStatusNote ?? "Protected by hardware Data Protection Keychain ACL")
                                            : (store.biometryStatusNote ?? "Store derived key in hardware Data Protection Keychain")
                                    )
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(Theme.textMuted)
                                }
                                Spacer()
                                Toggle(
                                    "",
                                    isOn: Binding(
                                        get: { store.biometryEnabled || showTouchIDConfirm },
                                        set: { newValue in
                                            if !newValue {
                                                showTouchIDConfirm = false
                                                touchIDPassword = ""
                                                touchIDError = nil
                                                if store.biometryEnabled {
                                                    store.disableTouchID()
                                                }
                                            } else if !store.biometryEnabled {
                                                touchIDPassword = ""
                                                touchIDError = nil
                                                showTouchIDConfirm = true
                                            }
                                        }
                                    )
                                )
                                .toggleStyle(.switch)
                                .labelsHidden()
                            }

                            if showTouchIDConfirm && !store.biometryEnabled {
                                VStack(alignment: .leading, spacing: 8) {
                                    SecureField("Confirm master password to enable Touch ID", text: $touchIDPassword)
                                        .textFieldStyle(.plain)
                                        .font(.system(size: 13))
                                        .foregroundStyle(Theme.textPrimary)
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 7)
                                        .background(Theme.bgInput)
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 7)
                                                .stroke(Theme.borderSubtle, lineWidth: 1)
                                        )
                                        .clipShape(RoundedRectangle(cornerRadius: 7))

                                    if let touchIDError {
                                        Text(touchIDError)
                                            .font(.system(size: 11.5))
                                            .foregroundStyle(Color(nsColor: .systemRed))
                                    }

                                    HStack(spacing: 8) {
                                        Button {
                                            guard !isEnablingTouchID, !touchIDPassword.isEmpty else { return }
                                            isEnablingTouchID = true
                                            touchIDError = nil
                                            let pw = touchIDPassword
                                            store.enableTouchID(currentPassword: pw) { result in
                                                isEnablingTouchID = false
                                                switch result {
                                                case .success:
                                                    touchIDPassword = ""
                                                    showTouchIDConfirm = false
                                                case .failure(let err):
                                                    touchIDError = err.localizedDescription
                                                }
                                            }
                                        } label: {
                                            Text(isEnablingTouchID ? "Enabling…" : "Enable Touch ID")
                                                .font(.system(size: 12.5, weight: .medium))
                                                .foregroundStyle(Theme.textOnLight)
                                                .padding(.horizontal, 14)
                                                .frame(height: 30)
                                                .background(Theme.bgButtonPrimary)
                                                .clipShape(RoundedRectangle(cornerRadius: 7))
                                        }
                                        .buttonStyle(.plain)
                                        .disabled(isEnablingTouchID || touchIDPassword.isEmpty)

                                        Button {
                                            touchIDPassword = ""
                                            touchIDError = nil
                                            showTouchIDConfirm = false
                                        } label: {
                                            Text("Cancel")
                                                .font(.system(size: 12.5, weight: .medium))
                                                .foregroundStyle(Theme.textSecondary)
                                                .padding(.horizontal, 12)
                                                .frame(height: 30)
                                                .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderSubtle, lineWidth: 1))
                                                .clipShape(RoundedRectangle(cornerRadius: 7))
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                        }
                    }

                    VStack(alignment: .leading, spacing: 10) {
                        Text("Auto-lock after inactivity")
                            .font(.system(size: 13))
                            .foregroundStyle(Theme.textSecondary)

                        HStack(spacing: 8) {
                            ForEach(autoLockOptions, id: \.value) { opt in
                                optionChip(
                                    title: opt.label,
                                    selected: settings.autoLockMinutes == opt.value
                                ) {
                                    settings.autoLockMinutes = opt.value
                                }
                            }
                        }
                    }

                    toggleRow(
                        title: "Lock on sleep & screen lock",
                        subtitle: "Automatically lock vault (and browser extensions) when your Mac sleeps or locks",
                        isOn: $settings.lockOnSleep
                    )

                    toggleRow(
                        title: "Hide revealed password in background",
                        subtitle: "Mask password automatically when switching to another app",
                        isOn: $settings.hidePasswordInBackground
                    )
                }

                // VAULT & BACKUP
                section("VAULT & BACKUP") {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 10) {
                            Button {
                                store.importApplePasswords { res in
                                    switch res {
                                    case .success(let summary):
                                        var parts: [String] = []
                                        parts.append("\(summary.importedEntries) passwords")
                                        if summary.importedTotp > 0 {
                                            parts.append("\(summary.importedTotp) with 2FA")
                                        }
                                        if summary.importedPasskeys > 0 {
                                            parts.append("\(summary.importedPasskeys) passkeys")
                                        }
                                        if summary.skippedDuplicates > 0 {
                                            parts.append("\(summary.skippedDuplicates) duplicates skipped")
                                        }
                                        importIsError = false
                                        importStatusMessage = "Imported: " + parts.joined(separator: ", ") + ". Remember to delete the exported CSV file."
                                    case .failure(let err):
                                        importIsError = true
                                        importStatusMessage = err.localizedDescription
                                    }
                                }
                            } label: {
                                HStack(spacing: 6) {
                                    Image(systemName: "square.and.arrow.down")
                                        .font(.system(size: 11.5, weight: .medium))
                                    Text("Import from Apple Passwords…")
                                        .font(.system(size: 12.5, weight: .medium))
                                }
                                .foregroundStyle(Theme.textPrimary)
                                .padding(.horizontal, 14)
                                .frame(height: 32)
                                .background(Theme.bgInput)
                                .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderInput, lineWidth: 1))
                                .clipShape(RoundedRectangle(cornerRadius: 7))
                            }
                            .buttonStyle(.plain)

                            Button {
                                showPasswordChange.toggle()
                                passwordChangeError = nil
                            } label: {
                                Text("Change Master Password")
                                    .font(.system(size: 12.5, weight: .medium))
                                    .foregroundStyle(Theme.textPrimary)
                                    .padding(.horizontal, 14)
                                    .frame(height: 32)
                                    .background(Theme.bgInput)
                                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderInput, lineWidth: 1))
                                    .clipShape(RoundedRectangle(cornerRadius: 7))
                            }
                            .buttonStyle(.plain)
                        }

                        HStack(spacing: 10) {
                            Button {
                                store.exportEncryptedBackup()
                            } label: {
                                Text("Export Encrypted Backup")
                                    .font(.system(size: 12.5, weight: .medium))
                                    .foregroundStyle(Theme.textPrimary)
                                    .padding(.horizontal, 14)
                                    .frame(height: 32)
                                    .background(Theme.bgInput)
                                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderInput, lineWidth: 1))
                                    .clipShape(RoundedRectangle(cornerRadius: 7))
                            }
                            .buttonStyle(.plain)

                            Button {
                                restoreStatusMessage = nil
                                restoreIsError = false
                                pendingRestoreBytes = nil
                                restorePassword = ""
                                isRestoringBackup = true
                                store.restoreOrMergeBackup { result in
                                    isRestoringBackup = false
                                    switch result {
                                    case .merged(let count):
                                        restoreIsError = false
                                        restoreStatusMessage = count == 0
                                            ? "Backup already matches your current vault."
                                            : "Merged \(count) change\(count == 1 ? "" : "s") from encrypted backup."
                                    case .needsPassword(let bytes):
                                        pendingRestoreBytes = bytes
                                        restoreIsError = false
                                        restoreStatusMessage = "This backup uses a different master password or key. Enter its password to merge:"
                                    case .cancelled:
                                        break
                                    case .failed(let msg):
                                        restoreIsError = true
                                        restoreStatusMessage = msg
                                    }
                                }
                            } label: {
                                Text(isRestoringBackup ? "Merging…" : "Restore / Merge Backup…")
                                    .font(.system(size: 12.5, weight: .medium))
                                    .foregroundStyle(Theme.textPrimary)
                                    .padding(.horizontal, 14)
                                    .frame(height: 32)
                                    .background(Theme.bgInput)
                                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderInput, lineWidth: 1))
                                    .clipShape(RoundedRectangle(cornerRadius: 7))
                            }
                            .buttonStyle(.plain)
                            .disabled(isRestoringBackup)

                            Button {
                                showJsonExportPrompt.toggle()
                                exportError = nil
                            } label: {
                                Text("Export JSON…")
                                    .font(.system(size: 12.5, weight: .medium))
                                    .foregroundStyle(Theme.textSecondary)
                                    .padding(.horizontal, 12)
                                    .frame(height: 32)
                                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderSubtle, lineWidth: 1))
                                    .clipShape(RoundedRectangle(cornerRadius: 7))
                            }
                            .buttonStyle(.plain)
                        }
                    }

                    if let restoreStatusMessage {
                        Text(restoreStatusMessage)
                            .font(.system(size: 11.5))
                            .foregroundStyle(restoreIsError ? Theme.danger : Theme.success)
                    }

                    if let pendingBytes = pendingRestoreBytes {
                        HStack(spacing: 8) {
                            SecureField("Backup master password", text: $restorePassword)
                                .textFieldStyle(.plain)
                                .font(.system(size: 13, design: .monospaced))
                                .padding(9)
                                .background(Theme.bgInput)
                                .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderInput, lineWidth: 1))
                                .clipShape(RoundedRectangle(cornerRadius: 7))

                            Button(isRestoringBackup ? "Merging…" : "Merge") {
                                let pw = restorePassword
                                restorePassword = ""
                                isRestoringBackup = true
                                store.mergeEncryptedBackupData(pendingBytes, password: pw) { result in
                                    isRestoringBackup = false
                                    switch result {
                                    case .merged(let count):
                                        pendingRestoreBytes = nil
                                        restoreIsError = false
                                        restoreStatusMessage = count == 0
                                            ? "Backup already matches your current vault."
                                            : "Merged \(count) change\(count == 1 ? "" : "s") from encrypted backup."
                                    case .needsPassword:
                                        restoreIsError = true
                                        restoreStatusMessage = "Wrong backup master password."
                                    case .cancelled:
                                        pendingRestoreBytes = nil
                                    case .failed(let msg):
                                        restoreIsError = true
                                        restoreStatusMessage = msg
                                    }
                                }
                            }
                            .buttonStyle(.plain)
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(Theme.textOnLight)
                            .padding(.horizontal, 14)
                            .frame(height: 32)
                            .background(Theme.bgButtonPrimary)
                            .clipShape(RoundedRectangle(cornerRadius: 7))
                            .disabled(isRestoringBackup || restorePassword.isEmpty)
                        }
                        .frame(maxWidth: 380)
                    }

                    if let importStatusMessage {
                        Text(importStatusMessage)
                            .font(.system(size: 11.5))
                            .foregroundStyle(importIsError ? Theme.danger : Theme.success)
                    }

                    Text("To import: open Apple Passwords → File → Export All Passwords to File… (.csv) or CXF (.json).")
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.textMuted)

                    if showPasswordChange {
                        VStack(alignment: .leading, spacing: 10) {
                            SecureField("Current master password", text: $currentPassword)
                                .textFieldStyle(.plain)
                                .font(.system(size: 13, design: .monospaced))
                                .padding(10)
                                .background(Theme.bgInput)
                                .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderInput, lineWidth: 1))
                                .clipShape(RoundedRectangle(cornerRadius: 7))

                            SecureField("New master password (min 12 chars)", text: $newPassword)
                                .textFieldStyle(.plain)
                                .font(.system(size: 13, design: .monospaced))
                                .padding(10)
                                .background(Theme.bgInput)
                                .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderInput, lineWidth: 1))
                                .clipShape(RoundedRectangle(cornerRadius: 7))

                            if !newPassword.isEmpty {
                                let st = evaluatePasswordStrength(password: newPassword)
                                HStack(spacing: 10) {
                                    GeometryReader { geo in
                                        ZStack(alignment: .leading) {
                                            Rectangle().fill(Theme.progressTrack).frame(height: 2)
                                            Rectangle()
                                                .fill(Theme.securityColor(for: st.score))
                                                .frame(width: geo.size.width * (CGFloat(st.score) / 100.0), height: 2)
                                        }
                                        .frame(maxHeight: .infinity, alignment: .center)
                                    }
                                    .frame(height: 10)
                                    Text("\(st.score)% \(st.label)")
                                        .font(.system(size: 11, weight: .medium))
                                        .foregroundStyle(Theme.securityColor(for: st.score))
                                }
                            }

                            SecureField("Confirm new master password", text: $confirmNewPassword)
                                .textFieldStyle(.plain)
                                .font(.system(size: 13, design: .monospaced))
                                .padding(10)
                                .background(Theme.bgInput)
                                .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderInput, lineWidth: 1))
                                .clipShape(RoundedRectangle(cornerRadius: 7))

                            if let passwordChangeError {
                                Text(passwordChangeError)
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(Theme.danger)
                            }

                            Button(action: submitPasswordChange) {
                                Text(isChangingPassword ? "Re-encrypting…" : "Update Master Password")
                                    .font(.system(size: 12.5, weight: .semibold))
                                    .foregroundStyle(Theme.textOnLight)
                                    .padding(.horizontal, 14)
                                    .frame(height: 32)
                                    .background(Theme.bgButtonPrimary)
                                    .clipShape(RoundedRectangle(cornerRadius: 7))
                            }
                            .buttonStyle(.plain)
                            .disabled(isChangingPassword)
                        }
                        .frame(maxWidth: 380)
                        .padding(.top, 4)
                    }

                    if showJsonExportPrompt {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Confirm master password to export unencrypted JSON:")
                                .font(.system(size: 12))
                                .foregroundStyle(Theme.textSecondary)
                            HStack(spacing: 8) {
                                SecureField("Master password", text: $exportPassword)
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 13, design: .monospaced))
                                    .padding(9)
                                    .background(Theme.bgInput)
                                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderInput, lineWidth: 1))
                                    .clipShape(RoundedRectangle(cornerRadius: 7))

                                Button("Export") {
                                    let pw = exportPassword
                                    exportPassword = ""
                                    exportError = nil
                                    store.exportJsonBackup(currentPassword: pw) { res in
                                        switch res {
                                        case .success:
                                            showJsonExportPrompt = false
                                        case .failure(let err):
                                            exportError = err.localizedDescription
                                        }
                                    }
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(Theme.textOnLight)
                                .padding(.horizontal, 14)
                                .frame(height: 32)
                                .background(Theme.bgButtonPrimary)
                                .clipShape(RoundedRectangle(cornerRadius: 7))
                            }
                            if let exportError {
                                Text(exportError)
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(Theme.danger)
                            }
                        }
                        .frame(maxWidth: 380)
                        .padding(.top, 4)
                    }

                    Text("Automatic backups are not kept. Use Export Encrypted Backup regularly to back up your vault.")
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.textMuted)
                }

                // GENERATOR
                section("PASSWORD GENERATOR") {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Default length")
                                .font(.system(size: 13.5, weight: .medium))
                                .foregroundStyle(Theme.textPrimary)
                            Spacer()
                            Text("\(settings.defaultPasswordLength) chars")
                                .font(.system(size: 12.5, design: .monospaced))
                                .foregroundStyle(settings.accentColor)
                        }
                        Slider(
                            value: Binding(
                                get: { Double(settings.defaultPasswordLength) },
                                set: { settings.defaultPasswordLength = Int($0.rounded()) }
                            ),
                            in: 12...40,
                            step: 1
                        )
                        .tint(settings.accentColor)
                    }

                    toggleRow(
                        title: "Include symbols",
                        subtitle: "Use !@#$%^&*-_=+? in generated passwords",
                        isOn: $settings.defaultIncludeSymbols
                    )
                }
            }
            .padding(.horizontal, 48)
            .padding(.top, 28)
            .padding(.bottom, 48)
            .frame(maxWidth: 760, alignment: .leading)
            .frame(maxWidth: .infinity)
            .background(ScrollViewIndicatorHider(hidden: settings.hideScrollBars))
            }
            .scrollIndicators(settings.hideScrollBars ? .hidden : .automatic)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Theme.bgDetail)
        .onAppear {
            store.refreshSyncConfigState()
            if syncURLDraft.isEmpty {
                syncURLDraft = settings.syncServerURL
            }
        }
        .onDisappear {
            currentPassword = ""
            newPassword = ""
            confirmNewPassword = ""
            exportPassword = ""
            syncTokenDraft = ""
            syncRotationPassword = ""
        }
    }

    @ViewBuilder
    private var syncSectionContent: some View {
        if store.isSyncConfigured {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 10) {
                    Circle()
                        .fill(syncStatusDotColor)
                        .frame(width: 8, height: 8)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(settings.syncServerURL)
                            .font(.system(size: 13, weight: .medium, design: .monospaced))
                            .foregroundStyle(Theme.textPrimary)
                            .textSelection(.enabled)
                        Text(syncStatusSubtitle)
                            .font(.system(size: 11.5))
                            .foregroundStyle(syncStatusSubtitleColor)
                    }
                    Spacer()
                }

                if store.syncNeedsNewPassword != nil {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Master password was changed on another device. Enter the new master password to merge your local changes and switch to the new key:")
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.warning)

                        SecureField("New master password", text: $syncRotationPassword)
                            .textFieldStyle(.plain)
                            .font(.system(size: 13))
                            .foregroundStyle(Theme.textPrimary)
                            .padding(.horizontal, 10)
                            .frame(height: 32)
                            .background(Theme.bgInput)
                            .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderInput, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 7))
                            .frame(maxWidth: 340)
                            .onSubmit { submitSyncPasswordRotation() }

                        if let syncRotationError {
                            Text(syncRotationError)
                                .font(.system(size: 11.5))
                                .foregroundStyle(Theme.danger)
                        }

                        Button {
                            submitSyncPasswordRotation()
                        } label: {
                            Text(isCompletingRotation ? "Updating…" : "Adopt New Password & Sync")
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(Theme.textOnLight)
                                .padding(.horizontal, 14)
                                .frame(height: 30)
                                .background(Theme.bgButtonPrimary)
                                .clipShape(RoundedRectangle(cornerRadius: 7))
                        }
                        .buttonStyle(.plain)
                        .disabled(isCompletingRotation || syncRotationPassword.isEmpty)
                    }
                    .padding(12)
                    .background(Theme.bgInput.opacity(0.6))
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(Theme.warning.opacity(0.4), lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                }

                HStack(spacing: 10) {
                    Button {
                        store.syncNow(manual: true)
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "arrow.triangle.2.circlepath")
                                .font(.system(size: 11.5, weight: .medium))
                            Text(store.isSyncing ? "Syncing…" : "Sync Now")
                                .font(.system(size: 12.5, weight: .medium))
                        }
                        .foregroundStyle(Theme.textOnLight)
                        .padding(.horizontal, 14)
                        .frame(height: 30)
                        .background(Theme.bgButtonPrimary)
                        .clipShape(RoundedRectangle(cornerRadius: 7))
                    }
                    .buttonStyle(.plain)
                    .disabled(store.isSyncing)

                    Button {
                        store.disconnectSync()
                        syncURLDraft = ""
                        syncTokenDraft = ""
                        syncConfigError = nil
                        syncRotationPassword = ""
                        syncRotationError = nil
                    } label: {
                        Text("Disconnect")
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundStyle(Theme.danger)
                            .padding(.horizontal, 12)
                            .frame(height: 30)
                            .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.danger.opacity(0.35), lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 7))
                    }
                    .buttonStyle(.plain)
                }
            }
        } else {
            VStack(alignment: .leading, spacing: 10) {
                Text("Connect to your encrypted sync server (HTTPS only). The server stores an opaque encrypted blob and never sees your passwords.")
                    .font(.system(size: 12))
                    .foregroundStyle(Theme.textMuted)

                VStack(alignment: .leading, spacing: 6) {
                    Text("Server URL")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Theme.textSecondary)
                    TextField("https://homesrv.tail4135d8.ts.net/pass-sync", text: $syncURLDraft)
                        .textFieldStyle(.plain)
                        .font(.system(size: 13, design: .monospaced))
                        .foregroundStyle(Theme.textPrimary)
                        .padding(.horizontal, 10)
                        .frame(height: 32)
                        .background(Theme.bgInput)
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderInput, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 7))
                }
                .frame(maxWidth: 420)

                VStack(alignment: .leading, spacing: 6) {
                    Text("Device Token")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Theme.textSecondary)
                    SecureField("ps_…", text: $syncTokenDraft)
                        .textFieldStyle(.plain)
                        .font(.system(size: 13, design: .monospaced))
                        .foregroundStyle(Theme.textPrimary)
                        .padding(.horizontal, 10)
                        .frame(height: 32)
                        .background(Theme.bgInput)
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.borderInput, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 7))
                        .onSubmit { connectSyncServer() }
                }
                .frame(maxWidth: 420)

                if let syncConfigError {
                    Text(syncConfigError)
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.danger)
                }

                Button {
                    connectSyncServer()
                } label: {
                    Text("Connect & Sync")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(Theme.textOnLight)
                        .padding(.horizontal, 14)
                        .frame(height: 30)
                        .background(Theme.bgButtonPrimary)
                        .clipShape(RoundedRectangle(cornerRadius: 7))
                }
                .buttonStyle(.plain)
                .disabled(
                    syncURLDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || syncTokenDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
            }
        }
    }

    private var syncStatusDotColor: Color {
        if store.syncUnauthorized || (store.syncErrorMessage != nil && store.syncNeedsNewPassword == nil) {
            return Theme.danger
        }
        if store.syncNeedsNewPassword != nil {
            return Theme.warning
        }
        if store.isSyncing {
            return settings.accentColor
        }
        return Theme.success
    }

    private var syncStatusSubtitle: String {
        if store.isSyncing {
            return "Syncing…"
        }
        if let err = store.syncErrorMessage {
            return err
        }
        if let last = store.syncLastSyncedAt {
            let f = RelativeDateTimeFormatter()
            f.unitsStyle = .short
            return "Last synced \(f.localizedString(for: last, relativeTo: Date()))"
        }
        return "Connected — ready to sync"
    }

    private var syncStatusSubtitleColor: Color {
        if store.syncUnauthorized || (store.syncErrorMessage != nil && store.syncNeedsNewPassword == nil) {
            return Theme.danger
        }
        if store.syncNeedsNewPassword != nil {
            return Theme.warning
        }
        return Theme.textMuted
    }

    private func connectSyncServer() {
        syncConfigError = nil
        let url = syncURLDraft
        let tok = syncTokenDraft
        store.configureSync(serverURL: url, token: tok) { result in
            switch result {
            case .success:
                syncTokenDraft = ""
                syncConfigError = nil
            case .failure(let err):
                syncConfigError = err.localizedDescription
            }
        }
    }

    private func submitSyncPasswordRotation() {
        guard !isCompletingRotation, !syncRotationPassword.isEmpty else { return }
        isCompletingRotation = true
        syncRotationError = nil
        let pw = syncRotationPassword
        store.completeSyncPasswordRotation(newPassword: pw) { result in
            isCompletingRotation = false
            switch result {
            case .success:
                syncRotationPassword = ""
                syncRotationError = nil
            case .failure(let err):
                syncRotationError = err.localizedDescription
            }
        }
    }

    private func submitPasswordChange() {
        guard !isChangingPassword else { return }
        guard newPassword == confirmNewPassword else {
            passwordChangeError = "New passwords do not match."
            return
        }
        passwordChangeError = nil
        isChangingPassword = true
        let cur = currentPassword
        let next = newPassword
        store.changeMasterPassword(currentPassword: cur, newPassword: next) { result in
            isChangingPassword = false
            switch result {
            case .success:
                currentPassword = ""
                newPassword = ""
                confirmNewPassword = ""
                showPasswordChange = false
            case .failure(let err):
                passwordChangeError = err.localizedDescription
            }
        }
    }

    @ViewBuilder
    private func section<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(title)
                .font(.system(size: 11, weight: .medium))
                .tracking(1.3)
                .foregroundStyle(Theme.textMuted)

            VStack(alignment: .leading, spacing: 16) {
                content()
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.bottom, 20)
            .overlay(alignment: .bottom) {
                Rectangle()
                    .fill(Theme.borderSubtle)
                    .frame(height: 1)
            }
        }
    }

    private func toggleRow(title: String, subtitle: String, isOn: Binding<Bool>) -> some View {
        HStack(alignment: .center, spacing: 16) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 13.5, weight: .medium))
                    .foregroundStyle(Theme.textPrimary)
                Text(subtitle)
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.textMuted)
            }
            Spacer()
            Toggle("", isOn: isOn)
                .toggleStyle(.switch)
                .labelsHidden()
        }
    }

    private func optionChip(title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 12, weight: selected ? .semibold : .medium))
                .foregroundStyle(selected ? Theme.textOnLight : Theme.textSecondary)
                .padding(.horizontal, 12)
                .frame(height: 28)
                .background(selected ? Theme.bgButtonPrimary : Theme.bgInput)
                .overlay(
                    RoundedRectangle(cornerRadius: 7)
                        .stroke(selected ? Color.clear : Theme.borderInput, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 7))
        }
        .buttonStyle(.plain)
    }
}
