import AppKit
import SwiftUI

struct EntryDetailView: View {
    let entry: VaultEntry
    let store: VaultStore
    private let settings = AppSettings.shared

    @State private var revealPassword = false
    @State private var copiedUsername = false
    @State private var copiedPassword = false
    @State private var copyFeedbackTasks: [String: Task<Void, Never>] = [:]
    @State private var strength = PasswordStrength(score: 0, label: "Empty")
    @State private var highlightedPassword = AttributedString()

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                // Header
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        Text(entry.category.isEmpty ? "LOGIN" : entry.category.uppercased())
                            .font(.system(size: 11, weight: .medium))
                            .tracking(1.4)
                            .foregroundStyle(Theme.textMuted)

                        if !entry.folder.isEmpty {
                            Text("·")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(Theme.textMuted)
                            HStack(spacing: 4) {
                                Image(systemName: "folder.fill")
                                    .font(.system(size: 9.5))
                                Text(entry.folder.uppercased())
                                    .font(.system(size: 11, weight: .medium))
                                    .tracking(1.2)
                            }
                            .foregroundStyle(Theme.textSecondary)
                        }
                    }

                    HStack(alignment: .firstTextBaseline) {
                        Text(entry.title)
                            .font(.system(size: 32, weight: .semibold))
                            .foregroundStyle(Theme.textPrimary)
                        Spacer()
                        Text(EntryFormatters.relativeModified(from: entry.updatedAt))
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.textMuted)
                    }
                }
                .padding(.bottom, 40)

                // Fields
                VStack(alignment: .leading, spacing: 28) {
                    let idKind = VaultStore.identifierKind(for: entry.username)
                    fieldRow(label: entry.username.isEmpty ? "USERNAME" : idKind.label) {
                        CopyableValuePill(
                            isEnabled: !entry.username.isEmpty,
                            copied: copiedUsername,
                            help: entry.username.isEmpty ? "" : "Click to copy \(idKind.label.lowercased())",
                            action: triggerCopyUsername
                        ) {
                            Text(entry.username.isEmpty ? "—" : entry.username)
                                .font(.system(size: 15, design: .monospaced))
                                .foregroundStyle(Theme.textPrimary)
                                .lineLimit(1)
                        }
                        Spacer(minLength: 8)
                    }

                    VStack(alignment: .leading, spacing: 10) {
                        Text("PASSWORD")
                            .font(.system(size: 11, weight: .medium))
                            .tracking(1.3)
                            .foregroundStyle(Theme.textMuted)

                        HStack(alignment: .center, spacing: 12) {
                            CopyableValuePill(
                                isEnabled: !entry.password.isEmpty,
                                copied: copiedPassword,
                                help: entry.password.isEmpty ? "" : "Click to copy password",
                                action: triggerCopyPassword,
                                onHoverChanged: { hovering in
                                    guard !entry.password.isEmpty else {
                                        revealPassword = false
                                        return
                                    }
                                    withAnimation(.easeOut(duration: 0.15)) {
                                        revealPassword = hovering
                                    }
                                }
                            ) {
                                if entry.password.isEmpty {
                                    Text("—")
                                        .font(.system(size: 15, design: .monospaced))
                                        .foregroundStyle(Theme.textPrimary)
                                } else {
                                    ZStack(alignment: .leading) {
                                        // Keeps pill at least mask-wide so short passwords don't shrink out from under the cursor on hover.
                                        Text("••••••••••••••")
                                            .font(.system(size: 15, design: .monospaced))
                                            .tracking(2)
                                            .foregroundStyle(Theme.textPrimary)
                                            .opacity(revealPassword ? 0 : 1)
                                            .accessibilityHidden(revealPassword)

                                        if revealPassword {
                                            Text(highlightedPassword)
                                                .font(.system(size: 15, design: .monospaced))
                                                .lineLimit(1)
                                                .transition(.opacity)
                                        }
                                    }
                                }
                            }
                            Spacer(minLength: 8)
                        }

                        // Security bar
                        HStack(spacing: 12) {
                            GeometryReader { geo in
                                let trackHeight: CGFloat = 5
                                let fillWidth = min(
                                    geo.size.width,
                                    max(trackHeight, geo.size.width * (CGFloat(strength.score) / 100.0))
                                )
                                ZStack(alignment: .leading) {
                                    Capsule()
                                        .fill(Theme.progressTrack)
                                        .frame(height: trackHeight)
                                    if strength.score > 0 {
                                        Capsule()
                                            .fill(Theme.securityColor(for: strength.score))
                                            .frame(width: fillWidth, height: trackHeight)
                                            .animation(.easeInOut(duration: 0.2), value: strength.score)
                                    }
                                }
                                .frame(maxHeight: .infinity, alignment: .center)
                            }
                            .frame(height: 16)

                            Text("\(strength.score)% \(strength.label)")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(Theme.securityColor(for: strength.score))
                                .fixedSize()
                        }
                        .padding(.top, 2)
                    }

                    let allWebsites = ([entry.website] + entry.extraWebsites)
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                        .filter { !$0.isEmpty }

                    if allWebsites.count <= 1 {
                        fieldRow(label: "WEBSITE") {
                            Text(allWebsites.first ?? "—")
                                .font(.system(size: 15, design: .monospaced))
                                .foregroundStyle(Theme.textSecondary)
                                .textSelection(.enabled)
                            Spacer()
                            if let url = allWebsites.first {
                                iconButton(systemName: "arrow.up.right.square", help: "Open website") {
                                    store.openWebsiteURL(url)
                                }
                            }
                        }
                    } else {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("WEBSITES")
                                .font(.system(size: 11, weight: .medium))
                                .tracking(1.3)
                                .foregroundStyle(Theme.textMuted)

                            VStack(spacing: 8) {
                                ForEach(allWebsites, id: \.self) { url in
                                    HStack(alignment: .center, spacing: 12) {
                                        Text(url)
                                            .font(.system(size: 15, design: .monospaced))
                                            .foregroundStyle(Theme.textSecondary)
                                            .textSelection(.enabled)
                                            .lineLimit(1)
                                        Spacer()
                                        iconButton(systemName: "arrow.up.right.square", help: "Open website") {
                                            store.openWebsiteURL(url)
                                        }
                                    }
                                }
                            }
                            .padding(.bottom, 12)
                            .overlay(alignment: .bottom) {
                                Rectangle()
                                    .fill(Theme.borderSubtle)
                                    .frame(height: 1)
                            }
                        }
                    }

                    if !entry.totpSecret.isEmpty {
                        TotpRowView(entryID: entry.id, store: store) {
                            store.copyTotp(entryID: entry.id)
                        }
                    }

                    if !entry.notes.isEmpty {
                        fieldRow(label: "NOTES") {
                            Text(entry.notes)
                                .font(.system(size: 14))
                                .foregroundStyle(Theme.textSecondary)
                                .textSelection(.enabled)
                            Spacer()
                        }
                    }
                }
            }
            .padding(.horizontal, 52)
            .padding(.top, 28)
            .padding(.bottom, 32)
            .background(ScrollViewIndicatorHider(hidden: settings.hideScrollBars))
            }
            .scrollIndicators(settings.hideScrollBars ? .hidden : .automatic)
        }
        .background(Theme.bgDetail)
        .onAppear {
            refreshDerived()
        }
        .onDisappear {
            revealPassword = false
            highlightedPassword = AttributedString()
            strength = PasswordStrength(score: 0, label: "Empty")
            copyFeedbackTasks.values.forEach { $0.cancel() }
            copyFeedbackTasks.removeAll()
        }
        .onChange(of: entry.id) { _, _ in
            revealPassword = false
            copiedUsername = false
            copiedPassword = false
            copyFeedbackTasks.values.forEach { $0.cancel() }
            copyFeedbackTasks.removeAll()
            refreshDerived()
        }
        .onChange(of: entry.password) { _, _ in
            refreshDerived()
        }
        .onChange(of: settings.accentPreset) { _, _ in
            refreshHighlight()
        }
        .onChange(of: settings.highlightPasswordDigits) { _, _ in
            refreshHighlight()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willResignActiveNotification)) { _ in
            if settings.hidePasswordInBackground {
                revealPassword = false
            }
        }
    }

    private func triggerCopyUsername() {
        guard !entry.username.isEmpty else { return }
        store.copyUsername(entry.username)
        flashCopied(field: "username")
    }

    private func triggerCopyPassword() {
        guard !entry.password.isEmpty else { return }
        store.copyPassword(entryID: entry.id)
        flashCopied(field: "password")
    }

    private func flashCopied(field: String) {
        copyFeedbackTasks[field]?.cancel()
        withAnimation(.spring(response: 0.24, dampingFraction: 0.82)) {
            if field == "username" {
                copiedUsername = true
            } else {
                copiedPassword = true
            }
        }
        copyFeedbackTasks[field] = Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(1350))
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut(duration: 0.2)) {
                if field == "username" {
                    copiedUsername = false
                } else {
                    copiedPassword = false
                }
            }
        }
    }

    private func refreshDerived() {
        strength = evaluatePasswordStrength(password: entry.password)
        refreshHighlight()
    }

    private func refreshHighlight() {
        highlightedPassword = EntryFormatters.highlightedPassword(
            entry.password,
            accent: settings.accentColor,
            highlightDigits: settings.highlightPasswordDigits
        )
    }

    @ViewBuilder
    private func fieldRow<Content: View>(label: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(label)
                .font(.system(size: 11, weight: .medium))
                .tracking(1.3)
                .foregroundStyle(Theme.textMuted)

            HStack(alignment: .center, spacing: 12) {
                content()
            }
            .padding(.bottom, 12)
            .overlay(alignment: .bottom) {
                Rectangle()
                    .fill(Theme.borderSubtle)
                    .frame(height: 1)
            }
        }
    }

    private func iconButton(systemName: String, help: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: systemName)
                .font(.system(size: 14, weight: .regular))
                .foregroundStyle(Theme.textSecondary)
                .frame(width: 28, height: 28)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(help)
    }
}

private struct CopyableValuePill<Content: View>: View {
    let isEnabled: Bool
    let copied: Bool
    let help: String
    let action: () -> Void
    var onHoverChanged: ((Bool) -> Void)? = nil
    @ViewBuilder let content: () -> Content

    @State private var isHovered = false

    var body: some View {
        Button {
            guard isEnabled else { return }
            action()
        } label: {
            ZStack {
                content()
                    .opacity(copied ? 0 : 1)

                if copied {
                    HStack(spacing: 5) {
                        Image(systemName: "doc.on.doc.fill")
                            .font(.system(size: 11.5, weight: .medium))
                        Text("Copied")
                            .font(.system(size: 13, weight: .medium))
                    }
                    .foregroundStyle(Theme.textPrimary)
                    .transition(.opacity.combined(with: .scale(scale: 0.92)))
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(
                RoundedRectangle(cornerRadius: 8)
                    .fill(
                        copied && isEnabled
                            ? Theme.bgSelected
                            : (isHovered && isEnabled ? Color.primary.opacity(0.08) : Color.clear)
                    )
            )
            .contentShape(RoundedRectangle(cornerRadius: 8))
            .animation(.easeOut(duration: 0.15), value: isHovered)
            .animation(.easeOut(duration: 0.18), value: copied)
        }
        .buttonStyle(.plain)
        .padding(.horizontal, -8)
        .help(help)
        .onHover { hovering in
            isHovered = hovering
            onHoverChanged?(hovering)
        }
    }
}

/// Caches the computed TOTP code across its entire time step (e.g. 30s) so FFI is called once per period
/// instead of every second, and text selection is preserved across countdown ticks.
private struct TotpRowView: View {
    let entryID: String
    let store: VaultStore
    let onCopy: () -> Void

    @State private var code: String?
    @State private var period: UInt32 = 30
    @State private var stepEndEpoch: Int64 = 0
    @State private var isValid = true
    @State private var errorDetail: String?
    @State private var copied = false
    @State private var copiedTask: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("ONE-TIME PASSWORD (2FA)")
                .font(.system(size: 11, weight: .medium))
                .tracking(1.3)
                .foregroundStyle(Theme.textMuted)

            HStack(alignment: .center, spacing: 12) {
                if isValid, let code {
                    TimelineView(.periodic(from: .now.roundedDownToSecond, by: 1.0)) { context in
                        let nowSec = Int64(context.date.timeIntervalSince1970)
                        let rem = max(1, min(Int(period), Int(stepEndEpoch - nowSec)))
                        let progress = CGFloat(rem) / CGFloat(max(1, Int(period)))
                        let ringColor = rem <= 5 ? Theme.danger : Theme.success

                        HStack(spacing: 10) {
                            ZStack {
                                Circle()
                                    .stroke(Theme.progressTrack, lineWidth: 2.5)
                                Circle()
                                    .trim(from: 0, to: progress)
                                    .stroke(
                                        ringColor,
                                        style: StrokeStyle(lineWidth: 2.5, lineCap: .round)
                                    )
                                    .rotationEffect(.degrees(-90))
                                    .animation(
                                        rem == Int(period) ? nil : .linear(duration: 0.95),
                                        value: rem
                                    )
                            }
                            .frame(width: 18, height: 18)
                            .help("\(rem)s remaining")

                            CopyableValuePill(
                                isEnabled: true,
                                copied: copied,
                                help: "Click to copy 2FA code",
                                action: triggerCopy
                            ) {
                                Text(formatTotp(code))
                                    .font(.system(size: 17, weight: .medium, design: .monospaced))
                                    .tracking(1.5)
                                    .foregroundStyle(Theme.textPrimary)
                            }
                        }
                        .onChange(of: nowSec) { _, current in
                            if current >= stepEndEpoch {
                                recompute()
                            }
                        }
                    }

                    Spacer(minLength: 8)
                } else {
                    Text(errorDetail ?? "Invalid TOTP secret")
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.danger)
                    Spacer()
                }
            }
            .padding(.bottom, 12)
            .overlay(alignment: .bottom) {
                Rectangle()
                    .fill(Theme.borderSubtle)
                    .frame(height: 1)
            }
        }
        .onAppear { recompute() }
        .onDisappear {
            code = nil
            copiedTask?.cancel()
        }
        .onChange(of: entryID) { _, _ in
            copied = false
            copiedTask?.cancel()
            code = nil
            recompute()
        }
    }

    private func triggerCopy() {
        onCopy()
        copiedTask?.cancel()
        withAnimation(.spring(response: 0.24, dampingFraction: 0.82)) {
            copied = true
        }
        copiedTask = Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(1350))
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut(duration: 0.2)) {
                copied = false
            }
        }
    }

    private func recompute() {
        switch store.liveTotp(for: entryID) {
        case .success(let result):
            let nowSec = Int64(Date().timeIntervalSince1970)
            code = result.code
            period = result.period
            stepEndEpoch = nowSec + Int64(result.remainingSeconds)
            isValid = true
            errorDetail = nil
        case .failure(let err):
            code = nil
            isValid = false
            if case PassError.InvalidTotp(let message) = err {
                errorDetail = message
            } else {
                errorDetail = "Invalid TOTP secret"
            }
        }
    }

    private func formatTotp(_ raw: String) -> String {
        guard raw.count == 6 else { return raw }
        return "\(raw.prefix(3)) \(raw.suffix(3))"
    }
}

private extension Date {
    var roundedDownToSecond: Date {
        Date(timeIntervalSinceReferenceDate: floor(timeIntervalSinceReferenceDate))
    }
}
