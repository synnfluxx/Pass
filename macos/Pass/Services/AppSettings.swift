import AppKit
import Carbon
import Foundation
import Observation
import SwiftUI

enum HotkeyPreset: String, CaseIterable, Identifiable {
    case ctrlOptionP
    case cmdOptionP
    case ctrlShiftP
    case cmdShiftP
    case disabled

    var id: String { rawValue }

    var label: String {
        switch self {
        case .ctrlOptionP: return "⌃⌥P"
        case .cmdOptionP: return "⌘⌥P"
        case .ctrlShiftP: return "⌃⇧P"
        case .cmdShiftP: return "⌘⇧P"
        case .disabled: return "Off"
        }
    }

    var carbonConfig: (keyCode: UInt32, modifiers: UInt32)? {
        switch self {
        case .ctrlOptionP: return (UInt32(kVK_ANSI_P), UInt32(controlKey | optionKey))
        case .cmdOptionP: return (UInt32(kVK_ANSI_P), UInt32(cmdKey | optionKey))
        case .ctrlShiftP: return (UInt32(kVK_ANSI_P), UInt32(controlKey | shiftKey))
        case .cmdShiftP: return (UInt32(kVK_ANSI_P), UInt32(cmdKey | shiftKey))
        case .disabled: return nil
        }
    }
}

enum ThemeMode: String, CaseIterable, Identifiable {
    case system
    case dark
    case light

    var id: String { rawValue }

    var label: String {
        switch self {
        case .system: return "System"
        case .dark: return "Dark"
        case .light: return "Light"
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .dark: return .dark
        case .light: return .light
        }
    }

    var nsAppearance: NSAppearance? {
        switch self {
        case .system: return nil
        case .dark: return NSAppearance(named: .darkAqua)
        case .light: return NSAppearance(named: .aqua)
        }
    }
}

enum AccentPreset: String, CaseIterable, Identifiable {
    case cyan
    case blue
    case purple
    case mint
    case orange
    case green
    case mono

    var id: String { rawValue }

    var label: String {
        switch self {
        case .cyan: return "Cyan"
        case .blue: return "Blue"
        case .purple: return "Purple"
        case .mint: return "Mint"
        case .orange: return "Orange"
        case .green: return "Green"
        case .mono: return "Mono"
        }
    }

    private static let cyanColor = Color(nsColor: Theme.dynamicNS(light: 0x0071A4, dark: 0x64D2FF))
    private static let blueColor = Color(nsColor: Theme.dynamicNS(light: 0x0066CC, dark: 0x0A84FF))
    private static let purpleColor = Color(nsColor: Theme.dynamicNS(light: 0x8944AB, dark: 0xBF5AF2))
    private static let mintColor = Color(nsColor: Theme.dynamicNS(light: 0x00897B, dark: 0x63E6E2))
    private static let orangeColor = Color(nsColor: Theme.dynamicNS(light: 0xC95B00, dark: 0xFF9F0A))
    private static let greenColor = Color(nsColor: Theme.dynamicNS(light: 0x248A3D, dark: 0x30D158))
    private static let monoColor = Color(nsColor: Theme.dynamicNS(light: 0x111113, dark: 0xF5F5F7))

    var color: Color {
        switch self {
        case .cyan: return Self.cyanColor
        case .blue: return Self.blueColor
        case .purple: return Self.purpleColor
        case .mint: return Self.mintColor
        case .orange: return Self.orangeColor
        case .green: return Self.greenColor
        case .mono: return Self.monoColor
        }
    }
}

@MainActor
@Observable
final class AppSettings {
    static let shared = AppSettings()

    private let defaults = UserDefaults.standard

    var secureCopyEnabled: Bool {
        didSet { defaults.set(secureCopyEnabled, forKey: Keys.secureCopyEnabled) }
    }

    /// 0 = never clear automatically.
    var clipboardClearSeconds: Int {
        didSet { defaults.set(clipboardClearSeconds, forKey: Keys.clipboardClearSeconds) }
    }

    var accentPreset: AccentPreset {
        didSet { defaults.set(accentPreset.rawValue, forKey: Keys.accentPreset) }
    }

    var themeMode: ThemeMode {
        didSet {
            defaults.set(themeMode.rawValue, forKey: Keys.themeMode)
            applyAppearance()
        }
    }

    var highlightPasswordDigits: Bool {
        didSet { defaults.set(highlightPasswordDigits, forKey: Keys.highlightPasswordDigits) }
    }

    var hideScrollBars: Bool {
        didSet { defaults.set(hideScrollBars, forKey: Keys.hideScrollBars) }
    }

    /// 0 = never auto-lock on idle.
    var autoLockMinutes: Int {
        didSet {
            defaults.set(autoLockMinutes, forKey: Keys.autoLockMinutes)
            VaultConfig.writeSharedAutoLockMinutes(autoLockMinutes)
        }
    }

    var lockOnSleep: Bool {
        didSet { defaults.set(lockOnSleep, forKey: Keys.lockOnSleep) }
    }

    var hidePasswordInBackground: Bool {
        didSet { defaults.set(hidePasswordInBackground, forKey: Keys.hidePasswordInBackground) }
    }

    var defaultPasswordLength: Int {
        didSet { defaults.set(defaultPasswordLength, forKey: Keys.defaultPasswordLength) }
    }

    var defaultIncludeSymbols: Bool {
        didSet { defaults.set(defaultIncludeSymbols, forKey: Keys.defaultIncludeSymbols) }
    }

    var hotkeyPreset: HotkeyPreset {
        didSet {
            defaults.set(hotkeyPreset.rawValue, forKey: Keys.hotkeyPreset)
            onHotkeyChanged?(hotkeyPreset)
        }
    }

    var syncServerURL: String {
        didSet { defaults.set(syncServerURL, forKey: Keys.syncServerURL) }
    }

    var syncLastSyncedAt: Date? {
        didSet {
            if let syncLastSyncedAt {
                defaults.set(syncLastSyncedAt.timeIntervalSince1970, forKey: Keys.syncLastSyncedAt)
            } else {
                defaults.removeObject(forKey: Keys.syncLastSyncedAt)
            }
        }
    }

    var syncLastETag: String? {
        didSet {
            if let syncLastETag {
                defaults.set(syncLastETag, forKey: Keys.syncLastETag)
            } else {
                defaults.removeObject(forKey: Keys.syncLastETag)
            }
        }
    }

    var onHotkeyChanged: ((HotkeyPreset) -> Void)?

    var accentColor: Color {
        accentPreset.color
    }

    func applyAppearance() {
        NSApp?.appearance = themeMode.nsAppearance
    }

    private enum Keys {
        static let secureCopyEnabled = "pass.settings.secureCopyEnabled"
        static let clipboardClearSeconds = "pass.settings.clipboardClearSeconds"
        static let accentPreset = "pass.settings.accentPreset"
        static let themeMode = "pass.settings.themeMode"
        static let highlightPasswordDigits = "pass.settings.highlightPasswordDigits"
        static let hideScrollBars = "pass.settings.hideScrollBars"
        static let autoLockMinutes = "pass.settings.autoLockMinutes"
        static let lockOnSleep = "pass.settings.lockOnSleep"
        static let hidePasswordInBackground = "pass.settings.hidePasswordInBackground"
        static let defaultPasswordLength = "pass.settings.defaultPasswordLength"
        static let defaultIncludeSymbols = "pass.settings.defaultIncludeSymbols"
        static let hotkeyPreset = "pass.settings.hotkeyPreset"
        static let syncServerURL = "pass.settings.syncServerURL"
        static let syncLastSyncedAt = "pass.settings.syncLastSyncedAt"
        static let syncLastETag = "pass.settings.syncLastETag"
    }

    private init() {
        secureCopyEnabled = defaults.object(forKey: Keys.secureCopyEnabled) as? Bool ?? true
        clipboardClearSeconds = defaults.object(forKey: Keys.clipboardClearSeconds) as? Int ?? 30
        if let raw = defaults.string(forKey: Keys.accentPreset),
           let preset = AccentPreset(rawValue: raw) {
            accentPreset = preset
        } else {
            accentPreset = .cyan
        }
        if let rawTheme = defaults.string(forKey: Keys.themeMode),
           let mode = ThemeMode(rawValue: rawTheme) {
            themeMode = mode
        } else {
            themeMode = .dark
        }
        highlightPasswordDigits = defaults.object(forKey: Keys.highlightPasswordDigits) as? Bool ?? true
        hideScrollBars = defaults.object(forKey: Keys.hideScrollBars) as? Bool ?? false
        autoLockMinutes = defaults.object(forKey: Keys.autoLockMinutes) as? Int ?? 10
        lockOnSleep = defaults.object(forKey: Keys.lockOnSleep) as? Bool ?? true
        hidePasswordInBackground = defaults.object(forKey: Keys.hidePasswordInBackground) as? Bool ?? true
        defaultPasswordLength = defaults.object(forKey: Keys.defaultPasswordLength) as? Int ?? 20
        defaultIncludeSymbols = defaults.object(forKey: Keys.defaultIncludeSymbols) as? Bool ?? true
        if let rawHotkey = defaults.string(forKey: Keys.hotkeyPreset),
           let hk = HotkeyPreset(rawValue: rawHotkey) {
            hotkeyPreset = hk
        } else {
            hotkeyPreset = .ctrlOptionP
        }
        syncServerURL = defaults.string(forKey: Keys.syncServerURL) ?? ""
        if let ts = defaults.object(forKey: Keys.syncLastSyncedAt) as? Double, ts > 0 {
            syncLastSyncedAt = Date(timeIntervalSince1970: ts)
        } else {
            syncLastSyncedAt = nil
        }
        syncLastETag = defaults.string(forKey: Keys.syncLastETag)
        VaultConfig.writeSharedAutoLockMinutes(autoLockMinutes)
    }
}

/// Applies scroll bar visibility both at the SwiftUI level and directly on AppKit `NSScrollView`
/// instances so hiding works reliably even when macOS System Settings is set to "Show scroll bars: Always".
enum ScrollBarStyler {
    @MainActor
    static func apply(hidden: Bool, in rootView: NSView?) {
        guard let rootView else { return }
        if let sv = rootView as? NSScrollView {
            configure(sv, hidden: hidden)
        }
        for subview in rootView.subviews {
            apply(hidden: hidden, in: subview)
        }
    }

    @MainActor
    static func configure(_ scrollView: NSScrollView, hidden: Bool) {
        let targetStyle: NSScroller.Style = hidden ? .overlay : NSScroller.preferredScrollerStyle
        if scrollView.scrollerStyle != targetStyle {
            scrollView.scrollerStyle = targetStyle
        }
        if scrollView.hasVerticalScroller != !hidden {
            scrollView.hasVerticalScroller = !hidden
        }
        if scrollView.hasHorizontalScroller {
            scrollView.hasHorizontalScroller = false
        }
        if scrollView.autohidesScrollers != hidden {
            scrollView.autohidesScrollers = hidden
        }
        if let vScroller = scrollView.verticalScroller {
            if vScroller.isHidden != hidden {
                vScroller.isHidden = hidden
            }
            let targetAlpha: CGFloat = hidden ? 0 : 1
            if vScroller.alphaValue != targetAlpha {
                vScroller.alphaValue = targetAlpha
            }
        }
        if let hScroller = scrollView.horizontalScroller {
            if !hScroller.isHidden {
                hScroller.isHidden = true
            }
            if hScroller.alphaValue != 0 {
                hScroller.alphaValue = 0
            }
        }
    }
}

struct ScrollViewIndicatorHider: NSViewRepresentable {
    let hidden: Bool

    func makeNSView(context: Context) -> IndicatorHiderNSView {
        let view = IndicatorHiderNSView()
        view.hideScrollBars = hidden
        return view
    }

    func updateNSView(_ nsView: IndicatorHiderNSView, context: Context) {
        nsView.hideScrollBars = hidden
        nsView.sync()
    }

    final class IndicatorHiderNSView: NSView {
        var hideScrollBars: Bool = false {
            didSet {
                if oldValue != hideScrollBars {
                    sync()
                }
            }
        }

        private weak var observedScrollView: NSScrollView?
        private var kvoTokens: [NSKeyValueObservation] = []
        private var styleObserver: NSObjectProtocol?
        private var isApplying = false

        deinit {
            kvoTokens.removeAll()
            if let styleObserver {
                NotificationCenter.default.removeObserver(styleObserver)
            }
        }

        override func viewDidMoveToSuperview() {
            super.viewDidMoveToSuperview()
            sync()
        }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            sync()
            // SwiftUI's ScrollView often enables scrollers on the next layout turn after attaching to a window.
            DispatchQueue.main.async { [weak self] in
                self?.sync()
            }
        }

        override func layout() {
            super.layout()
            if hideScrollBars {
                applyNow()
            }
        }

        @MainActor
        func sync() {
            let sv = enclosingScrollView
            if observedScrollView !== sv {
                kvoTokens.removeAll()
                observedScrollView = sv
                if let sv {
                    attachObservers(to: sv)
                }
            }

            if styleObserver == nil {
                styleObserver = NotificationCenter.default.addObserver(
                    forName: NSScroller.preferredScrollerStyleDidChangeNotification,
                    object: nil,
                    queue: .main
                ) { [weak self] _ in
                    MainActor.assumeIsolated {
                        self?.applyNow()
                    }
                }
            }

            applyNow()
        }

        @MainActor
        private func attachObservers(to scrollView: NSScrollView) {
            let enforce: () -> Void = { [weak self] in
                guard let self, self.hideScrollBars else { return }
                self.applyNow()
            }

            kvoTokens = [
                scrollView.observe(\.hasVerticalScroller, options: [.new]) { _, _ in
                    Task { @MainActor in enforce() }
                },
                scrollView.observe(\.scrollerStyle, options: [.new]) { _, _ in
                    Task { @MainActor in enforce() }
                },
                scrollView.observe(\.verticalScroller, options: [.new]) { _, _ in
                    Task { @MainActor in enforce() }
                },
            ]
        }

        @MainActor
        private func applyNow() {
            guard !isApplying else { return }
            isApplying = true
            defer { isApplying = false }

            if let sv = enclosingScrollView {
                ScrollBarStyler.configure(sv, hidden: hideScrollBars)
            }
            if let contentView = window?.contentView {
                ScrollBarStyler.apply(hidden: hideScrollBars, in: contentView)
            }
        }
    }
}

extension View {
    func appScrollBarVisibility(hidden: Bool) -> some View {
        self
            .scrollIndicators(hidden ? .hidden : .automatic)
            .background(ScrollViewIndicatorHider(hidden: hidden))
    }
}
