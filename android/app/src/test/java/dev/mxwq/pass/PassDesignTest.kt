package dev.mxwq.pass

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import dev.mxwq.pass.ui.theme.passColorScheme
import dev.mxwq.pass.ui.screens.entryMonogram
import dev.mxwq.pass.ui.theme.strengthColor
import dev.mxwq.pass.ui.theme.PassColors
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PassDesignTest {
    @Test
    fun monogramsMatchDesktop() {
        assertEquals("GH", entryMonogram("GitHub"))
        assertEquals("ЯП", entryMonogram("яндекс почта"))
        assertEquals("AT", entryMonogram("Atlas"))
        assertEquals("??", entryMonogram("   "))
    }

    @Test
    fun strengthUsesDesktopThresholds() {
        assertEquals(PassColors.DangerDark, strengthColor(39, true))
        assertEquals(PassColors.WarningLight, strengthColor(40, false))
        assertEquals(PassColors.WarningDark, strengthColor(69, true))
        assertEquals(PassColors.SuccessDark, strengthColor(70, true))
    }

    @Test
    fun lightPaletteMatchesMacOS() {
        val colors = passColorScheme(darkTheme = false)
        assertEquals(Color(0xFF111113), colors.primary)
        assertEquals(Color.White, colors.onPrimary)
        assertEquals(Color(0xFF0071A4), colors.secondary)
        assertEquals(Color(0xFFF5F5F7), colors.background)
        assertEquals(Color.White, colors.surface)
        assertEquals(Color(0xFFEFEFF2), colors.surfaceVariant)
        assertEquals(Color(0xFFE5E5EA), colors.surfaceContainerHighest)
    }

    @Test
    fun darkPaletteMatchesMacOS() {
        val colors = passColorScheme(darkTheme = true)
        assertEquals(Color(0xFFE5E5E7), colors.primary)
        assertEquals(Color(0xFF111113), colors.onPrimary)
        assertEquals(Color(0xFF64D2FF), colors.secondary)
        assertEquals(Color(0xFF111113), colors.background)
        assertEquals(Color(0xFF161618), colors.surface)
        assertEquals(Color(0xFF1E1E21), colors.surfaceVariant)
        assertEquals(Color(0xFF242428), colors.surfaceContainerHighest)
    }

    @Test
    fun wideVaultStartsAt840Dp() {
        assertFalse(isWideVault(839.dp))
        assertTrue(isWideVault(840.dp))
    }
}
