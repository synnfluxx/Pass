import AppKit
import SwiftUI

@main
struct PassApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @Environment(\.openWindow) private var openWindow
    private let store = VaultStore.shared
    private let settings = AppSettings.shared

    var body: some Scene {
        Window("Pass", id: "main") {
            Group {
                if store.isUnlocked {
                    MainView(store: store)
                } else {
                    LockView(store: store)
                }
            }
            .frame(minWidth: 820, minHeight: 540)
            .background(WindowAccessor(appearance: settings.themeMode.nsAppearance))
            .onAppear {
                appDelegate.openMainWindowAction = { [openWindow] in
                    openWindow(id: "main")
                }
            }
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 960, height: 620)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("New Entry") {
                    if store.isUnlocked {
                        store.isShowingSettings = false
                        store.isEditing = false
                        store.isCreating = true
                    }
                }
                .keyboardShortcut("n", modifiers: .command)
                .disabled(!store.isUnlocked)

                Button("New Folder") {
                    if store.isUnlocked {
                        store.isShowingSettings = false
                        store.isCreatingFolder = true
                    }
                }
                .keyboardShortcut("n", modifiers: [.command, .shift])
                .disabled(!store.isUnlocked)
            }
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") {
                    if store.isUnlocked {
                        store.openSettings()
                    }
                }
                .keyboardShortcut(",", modifiers: .command)
                .disabled(!store.isUnlocked)
            }
            CommandGroup(after: .appSettings) {
                Button("Lock Vault") {
                    store.lock()
                }
                .keyboardShortcut("l", modifiers: .command)
                .disabled(!store.isUnlocked)
            }
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var menuBar: MenuBarController?
    private var hotkey: GlobalHotkey?
    var openMainWindowAction: (() -> Void)?

    func applicationWillFinishLaunching(_ notification: Notification) {
        AppSettings.shared.applyAppearance()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        AppSettings.shared.applyAppearance()
        if let icon = NSImage(named: "AppIcon") ?? Bundle.main.image(forResource: "AppIcon") {
            NSApp.applicationIconImage = icon
        }
        menuBar = MenuBarController(store: VaultStore.shared) { [weak self] in
            self?.showMainWindow()
        }

        registerHotkey(for: AppSettings.shared.hotkeyPreset)
        AppSettings.shared.onHotkeyChanged = { [weak self] preset in
            self?.registerHotkey(for: preset)
        }
    }

    func registerHotkey(for preset: HotkeyPreset) {
        hotkey = nil
        if let cfg = preset.carbonConfig {
            hotkey = GlobalHotkey(keyCode: cfg.keyCode, modifiers: cfg.modifiers) { [weak self] in
                self?.menuBar?.togglePopover(nil)
            }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        SecureClipboard.shared.clearImmediatelyIfOwned()
        VaultStore.shared.lock()
    }

    func showMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        if let existing = NSApp.windows.first(where: { $0.canBecomeMain && $0.isVisible })
            ?? NSApp.windows.first(where: { $0.canBecomeMain }) {
            existing.makeKeyAndOrderFront(nil)
        } else {
            openMainWindowAction?()
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }
}

private struct WindowAccessor: NSViewRepresentable {
    let appearance: NSAppearance?

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        DispatchQueue.main.async {
            apply(to: view.window)
        }
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        DispatchQueue.main.async {
            apply(to: nsView.window)
        }
    }

    private func apply(to window: NSWindow?) {
        guard let window else { return }
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.isMovableByWindowBackground = false
        window.backgroundColor = Theme.bgDetailNS
        window.appearance = appearance
    }
}
