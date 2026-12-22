import AppKit
import SwiftUI

enum Theme {
    static let topBarHeight: CGFloat = 38

    private static func dynamic(light: UInt32, dark: UInt32, lightAlpha: CGFloat = 1, darkAlpha: CGFloat = 1) -> Color {
        Color(nsColor: dynamicNS(light: light, dark: dark, lightAlpha: lightAlpha, darkAlpha: darkAlpha))
    }

    static func dynamicNS(light: UInt32, dark: UInt32, lightAlpha: CGFloat = 1, darkAlpha: CGFloat = 1) -> NSColor {
        NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            let hex = isDark ? dark : light
            let alpha = isDark ? darkAlpha : lightAlpha
            return NSColor(
                srgbRed: CGFloat((hex >> 16) & 0xFF) / 255.0,
                green: CGFloat((hex >> 8) & 0xFF) / 255.0,
                blue: CGFloat(hex & 0xFF) / 255.0,
                alpha: alpha
            )
        }
    }

    static let bgSidebar = dynamic(light: 0xF5F5F7, dark: 0x111113)
    static let bgDetail = dynamic(light: 0xFFFFFF, dark: 0x161618)
    static let bgDetailNS = dynamicNS(light: 0xFFFFFF, dark: 0x161618)
    static let bgInput = dynamic(light: 0xEFEFF2, dark: 0x1E1E21)
    static let bgSelected = dynamic(light: 0xE5E5EA, dark: 0x242428)
    static let bgButtonPrimary = dynamic(light: 0x111113, dark: 0xE5E5E7)
    static let bgButtonPrimaryHover = dynamic(light: 0x000000, dark: 0xFFFFFF)

    static let borderSubtle = dynamic(light: 0x000000, dark: 0xFFFFFF, lightAlpha: 0.08, darkAlpha: 0.08)
    static let borderInput = dynamic(light: 0x000000, dark: 0xFFFFFF, lightAlpha: 0.12, darkAlpha: 0.11)
    static let borderSelected = dynamic(light: 0x000000, dark: 0xFFFFFF, lightAlpha: 0.16, darkAlpha: 0.15)
    static let progressTrack = dynamic(light: 0x000000, dark: 0xFFFFFF, lightAlpha: 0.10, darkAlpha: 0.12)
    static let rowHover = dynamic(light: 0x000000, dark: 0xFFFFFF, lightAlpha: 0.04, darkAlpha: 0.04)

    static let textPrimary = dynamic(light: 0x111113, dark: 0xF5F5F7)
    static let textSecondary = dynamic(light: 0x525257, dark: 0x98989E)
    static let textMuted = dynamic(light: 0x86868B, dark: 0x76767C)
    static let textOnLight = dynamic(light: 0xFFFFFF, dark: 0x111113)

    static let badgeFill = dynamic(light: 0x18181B, dark: 0xE8E8EA)
    static let badgeText = dynamic(light: 0xFFFFFF, dark: 0x111113)
    static let digitAccent = dynamic(light: 0x0071A4, dark: 0x64D2FF)
    static let danger = dynamic(light: 0xD70015, dark: 0xFF453A)
    static let warning = dynamic(light: 0xB27600, dark: 0xFFD60A)
    static let success = dynamic(light: 0x248A3D, dark: 0x30D158)

    static func securityColor(for score: UInt8) -> Color {
        switch score {
        case ..<40: return danger
        case ..<70: return warning
        default: return success
        }
    }
}

enum EntryFormatters {
    static func monogram(for title: String) -> String {
        let trimmed = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "??" }

        let upperChars = trimmed.filter { $0.isUppercase }
        if upperChars.count >= 2 {
            return String(upperChars.prefix(2))
        }

        let words = trimmed.split(whereSeparator: { !$0.isLetter && !$0.isNumber })
        if words.count >= 2 {
            let first = words[0].prefix(1)
            let second = words[1].prefix(1)
            return "\(first)\(second)".uppercased()
        }

        if trimmed.lowercased() == "dropbox" { return "DB" }
        return String(trimmed.prefix(2)).uppercased()
    }

    static func relativeModified(from unixSeconds: Int64) -> String {
        let delta = max(0, Int64(Date().timeIntervalSince1970) - unixSeconds)
        if delta < 60 { return "Modified just now" }
        if delta < 3600 { return "Modified \(delta / 60)m ago" }
        if delta < 86400 { return "Modified \(delta / 3600)h ago" }
        let days = delta / 86400
        if days < 30 { return "Modified \(days)d ago" }
        return "Modified \(days / 30)mo ago"
    }

    /// O(N) run-based highlighting of numeric digits inside a single AttributedString.
    static func highlightedPassword(
        _ password: String,
        accent: Color = Theme.digitAccent,
        highlightDigits: Bool = true
    ) -> AttributedString {
        var result = AttributedString(password)
        result.foregroundColor = Theme.textPrimary
        guard highlightDigits, !password.isEmpty else { return result }

        var idx = password.startIndex
        while idx < password.endIndex {
            if password[idx].isNumber {
                let runStart = idx
                while idx < password.endIndex && password[idx].isNumber {
                    idx = password.index(after: idx)
                }
                if let attrStart = AttributedString.Index(runStart, within: result),
                   let attrEnd = AttributedString.Index(idx, within: result) {
                    result[attrStart..<attrEnd].foregroundColor = accent
                }
            } else {
                idx = password.index(after: idx)
            }
        }
        return result
    }
}
