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
            RootWindowView(store: store, settings: settings)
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
        // Lock only Pass.app's local session on quit without kicking active browser extensions out.
        VaultStore.shared.lock(bumpGlobalEpoch: false)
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

private struct RootWindowView: View {
    @Bindable var store: VaultStore
    @Bindable var settings: AppSettings

    var body: some View {
        Group {
            if store.isUnlocked {
                MainView(store: store)
            } else {
                LockView(store: store)
            }
        }
        .frame(minWidth: 820, minHeight: 540)
        .scrollIndicators(settings.hideScrollBars ? .hidden : .automatic)
        .background(
            WindowAccessor(
                appearance: settings.themeMode.nsAppearance,
                hideScrollBars: settings.hideScrollBars
            )
        )
    }
}

private struct WindowAccessor: NSViewRepresentable {
    let appearance: NSAppearance?
    let hideScrollBars: Bool

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        let coordinator = context.coordinator
        DispatchQueue.main.async {
            apply(to: view.window, coordinator: coordinator)
        }
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        let coordinator = context.coordinator
        DispatchQueue.main.async {
            apply(to: nsView.window, coordinator: coordinator)
        }
    }

    private func apply(to window: NSWindow?, coordinator: Coordinator) {
        guard let window else { return }
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.isMovableByWindowBackground = false
        window.backgroundColor = Theme.bgDetailNS
        window.appearance = appearance
        coordinator.hideScrollBars = hideScrollBars
        ScrollBarStyler.apply(hidden: hideScrollBars, in: window.contentView)
        coordinator.attach(to: window)
    }

    @MainActor
    final class Coordinator {
        private weak var observedWindow: NSWindow?
        private var observers: [NSObjectProtocol] = []
        var hideScrollBars = false

        deinit {
            let center = NotificationCenter.default
            observers.forEach { center.removeObserver($0) }
        }

        func attach(to window: NSWindow) {
            if observedWindow !== window {
                let center = NotificationCenter.default
                observers.forEach { center.removeObserver($0) }
                observers.removeAll()
                observedWindow = window

                let names: [Notification.Name] = [
                    NSWindow.didResizeNotification,
                    NSWindow.didEndLiveResizeNotification,
                    NSWindow.didBecomeKeyNotification,
                    NSWindow.didResignKeyNotification,
                    NSWindow.didExitFullScreenNotification,
                ]
                for name in names {
                    observers.append(
                        center.addObserver(forName: name, object: window, queue: .main) { [weak self, weak window] _ in
                            MainActor.assumeIsolated {
                                guard let self, let window else { return }
                                self.positionTrafficLights(in: window)
                                ScrollBarStyler.apply(hidden: self.hideScrollBars, in: window.contentView)
                            }
                        }
                    )
                }

                if let titlebarView = window.standardWindowButton(.closeButton)?.superview {
                    titlebarView.postsFrameChangedNotifications = true
                    observers.append(
                        center.addObserver(
                            forName: NSView.frameDidChangeNotification,
                            object: titlebarView,
                            queue: .main
                        ) { [weak self, weak window] _ in
                            MainActor.assumeIsolated {
                                if let window { self?.positionTrafficLights(in: window) }
                            }
                        }
                    )
                }
            }
            positionTrafficLights(in: window)
        }

        private func positionTrafficLights(in window: NSWindow) {
            guard !window.styleMask.contains(.fullScreen) else { return }
            let types: [NSWindow.ButtonType] = [.closeButton, .miniaturizeButton, .zoomButton]
            let buttons = types.compactMap { window.standardWindowButton($0) }
            guard buttons.count == 3, let titlebarView = buttons[0].superview else { return }

            let targetCenterYInWindow = window.frame.height - Theme.topBarHeight / 2.0
            let targetCenterInTitlebar = titlebarView.convert(NSPoint(x: 0, y: targetCenterYInWindow), from: nil)
            let leadingX: CGFloat = 13
            let spacing: CGFloat = 20

            for (idx, button) in buttons.enumerated() {
                let btnSize = button.frame.size
                let targetY = round(targetCenterInTitlebar.y - btnSize.height / 2.0)
                let targetX = leadingX + CGFloat(idx) * spacing
                if abs(button.frame.origin.x - targetX) > 0.5 || abs(button.frame.origin.y - targetY) > 0.5 {
                    button.setFrameOrigin(NSPoint(x: targetX, y: targetY))
                }
            }
        }
    }
}
