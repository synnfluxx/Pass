import AppKit
import SwiftUI

@MainActor
final class MenuBarController {
    private var statusItem: NSStatusItem
    private var popover: NSPopover

    init(store: VaultStore, onOpenMainWindow: @escaping () -> Void) {
        self.statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        self.popover = NSPopover()
        self.popover.behavior = .transient
        self.popover.contentSize = NSSize(width: 320, height: 390)
        self.popover.contentViewController = NSHostingController(
            rootView: MenuBarPopoverView(
                store: store,
                onOpenApp: { [weak self] in
                    self?.closePopover()
                    onOpenMainWindow()
                },
                onBiometricUnlock: { [weak self] in
                    guard let self else { return }
                    // Prevent system Touch ID sheet from immediately dismissing the transient popover.
                    self.popover.behavior = .applicationDefined
                    store.unlockWithTouchID()
                    Task { @MainActor [weak self] in
                        while store.isBusy {
                            try? await Task.sleep(for: .milliseconds(100))
                        }
                        self?.popover.behavior = .transient
                    }
                }
            )
        )

        if let button = statusItem.button {
            button.image = NSImage(systemSymbolName: "key.fill", accessibilityDescription: "Pass")
            button.action = #selector(togglePopover(_:))
            button.target = self
        }
    }

    @objc func togglePopover(_ sender: AnyObject?) {
        if popover.isShown {
            closePopover()
        } else if let button = statusItem.button {
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    func closePopover() {
        popover.behavior = .transient
        popover.performClose(nil)
    }
}

private struct MenuBarPopoverView: View {
    @Bindable var store: VaultStore
    private let settings = AppSettings.shared
    let onOpenApp: () -> Void
    let onBiometricUnlock: () -> Void
    @State private var query = ""

    private var matches: [EntrySummary] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return Array(store.entries.prefix(8)) }
        return store.entries.filter {
            $0.title.lowercased().contains(q)
                || $0.subtitle.lowercased().contains(q)
                || $0.username.lowercased().contains(q)
                || $0.website.lowercased().contains(q)
                || $0.extraWebsites.contains { $0.lowercased().contains(q) }
                || $0.folder.lowercased().contains(q)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            if store.isUnlocked {
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.textMuted)
                    TextField("Quick search...", text: $query)
                        .textFieldStyle(.plain)
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.textPrimary)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .background(Theme.bgInput)

                Rectangle().fill(Theme.borderSubtle).frame(height: 1)

                ScrollView {
                    LazyVStack(spacing: 2) {
                        ForEach(matches, id: \.id) { entry in
                            HStack(spacing: 10) {
                                RoundedRectangle(cornerRadius: 6)
                                    .fill(Theme.badgeFill)
                                    .frame(width: 26, height: 26)
                                    .overlay {
                                        Text(EntryFormatters.monogram(for: entry.title))
                                            .font(.system(size: 10, weight: .bold))
                                            .foregroundStyle(Theme.badgeText)
                                    }

                                VStack(alignment: .leading, spacing: 1) {
                                    Text(entry.title)
                                        .font(.system(size: 12.5, weight: .medium))
                                        .foregroundStyle(Theme.textPrimary)
                                    Text(entry.username)
                                        .font(.system(size: 11))
                                        .foregroundStyle(Theme.textMuted)
                                        .lineLimit(1)
                                }

                                Spacer()

                                if entry.hasTotp {
                                    Button {
                                        store.copyTotp(entryID: entry.id)
                                    } label: {
                                        Image(systemName: "clock")
                                            .font(.system(size: 12))
                                            .foregroundStyle(Theme.textSecondary)
                                            .frame(width: 26, height: 26)
                                    }
                                    .buttonStyle(.plain)
                                    .help("Copy 2FA code")
                                }

                                Button {
                                    store.copyPassword(entryID: entry.id)
                                } label: {
                                    Image(systemName: "key")
                                        .font(.system(size: 12))
                                        .foregroundStyle(Theme.textSecondary)
                                        .frame(width: 26, height: 26)
                                }
                                .buttonStyle(.plain)
                                .help("Copy password")

                                Button {
                                    store.copyUsername(entry.username)
                                } label: {
                                    Image(systemName: "person")
                                        .font(.system(size: 12))
                                        .foregroundStyle(Theme.textSecondary)
                                        .frame(width: 26, height: 26)
                                }
                                .buttonStyle(.plain)
                                .help("Copy username")
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                        }
                    }
                    .padding(.vertical, 6)
                    .background(ScrollViewIndicatorHider(hidden: settings.hideScrollBars))
                }
                .scrollIndicators(settings.hideScrollBars ? .hidden : .automatic)

                if let toast = store.toastMessage {
                    Text(toast)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(Theme.textSecondary)
                        .lineLimit(1)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 5)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Theme.bgInput)
                }
            } else {
                VStack(spacing: 14) {
                    Spacer()
                    Image(systemName: "lock.fill")
                        .font(.system(size: 24))
                        .foregroundStyle(Theme.textSecondary)
                    Text("Vault Locked")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(Theme.textPrimary)

                    if let err = store.errorMessage {
                        Text(err)
                            .font(.system(size: 11))
                            .foregroundStyle(Theme.danger)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 16)
                    }

                    if store.hasExistingVault && store.biometryEnabled {
                        Button(action: onBiometricUnlock) {
                            Text(store.isBusy ? "Unlocking…" : "Unlock with Touch ID")
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(Theme.textOnLight)
                                .padding(.horizontal, 16)
                                .frame(height: 32)
                                .background(Theme.bgButtonPrimary)
                                .clipShape(RoundedRectangle(cornerRadius: 7))
                        }
                        .buttonStyle(.plain)
                        .disabled(store.isBusy)
                    } else {
                        Button("Open Pass to Unlock", action: onOpenApp)
                            .buttonStyle(.plain)
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(Theme.textOnLight)
                            .padding(.horizontal, 16)
                            .frame(height: 32)
                            .background(Theme.bgButtonPrimary)
                            .clipShape(RoundedRectangle(cornerRadius: 7))
                    }
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            }

            Rectangle().fill(Theme.borderSubtle).frame(height: 1)

            HStack {
                Button("Open Pass", action: onOpenApp)
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.textSecondary)
                Spacer()
                if store.isUnlocked {
                    Button("Lock") {
                        store.lock()
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.textMuted)
                }
            }
            .padding(.horizontal, 12)
            .frame(height: 34)
        }
        .background(Theme.bgDetail)
        .scrollIndicators(settings.hideScrollBars ? .hidden : .automatic)
        .onChange(of: store.isUnlocked) { _, unlocked in
            if !unlocked {
                query = ""
            }
        }
    }
}
