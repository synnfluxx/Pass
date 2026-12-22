package dev.mxwq.pass.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

object PassColors {
    val AccentLight = Color(0xFF0071A4)
    val AccentDark = Color(0xFF64D2FF)

    val DangerLight = Color(0xFFD70015)
    val DangerDark = Color(0xFFFF453A)

    val WarningLight = Color(0xFFB27600)
    val WarningDark = Color(0xFFFFD60A)

    val SuccessLight = Color(0xFF248A3D)
    val SuccessDark = Color(0xFF30D158)
}

private val DarkColors = darkColorScheme(
    primary = Color(0xFFE5E5E7),
    onPrimary = Color(0xFF111113),
    primaryContainer = Color(0xFF242428),
    onPrimaryContainer = Color(0xFFF5F5F7),
    secondary = PassColors.AccentDark,
    onSecondary = Color(0xFF111113),
    secondaryContainer = Color(0xFF242428),
    onSecondaryContainer = Color(0xFFF5F5F7),
    background = Color(0xFF111113),
    onBackground = Color(0xFFF5F5F7),
    surface = Color(0xFF161618),
    onSurface = Color(0xFFF5F5F7),
    surfaceVariant = Color(0xFF1E1E21),
    onSurfaceVariant = Color(0xFF98989E),
    surfaceContainerLowest = Color(0xFF111113),
    surfaceContainerLow = Color(0xFF161618),
    surfaceContainer = Color(0xFF161618),
    surfaceContainerHigh = Color(0xFF1E1E21),
    surfaceContainerHighest = Color(0xFF242428),
    outline = Color.White.copy(alpha = 0.11f),
    outlineVariant = Color.White.copy(alpha = 0.08f),
    error = PassColors.DangerDark,
    onError = Color(0xFF111113)
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF111113),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE5E5EA),
    onPrimaryContainer = Color(0xFF111113),
    secondary = PassColors.AccentLight,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE5E5EA),
    onSecondaryContainer = Color(0xFF111113),
    background = Color(0xFFF5F5F7),
    onBackground = Color(0xFF111113),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF111113),
    surfaceVariant = Color(0xFFEFEFF2),
    onSurfaceVariant = Color(0xFF525257),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color.White,
    surfaceContainer = Color.White,
    surfaceContainerHigh = Color(0xFFEFEFF2),
    surfaceContainerHighest = Color(0xFFE5E5EA),
    outline = Color.Black.copy(alpha = 0.12f),
    outlineVariant = Color.Black.copy(alpha = 0.08f),
    error = PassColors.DangerLight,
    onError = Color(0xFFFFFFFF)
)

internal fun strengthColor(score: Int, dark: Boolean) = when {
    score < 40 -> if (dark) PassColors.DangerDark else PassColors.DangerLight
    score < 70 -> if (dark) PassColors.WarningDark else PassColors.WarningLight
    else -> if (dark) PassColors.SuccessDark else PassColors.SuccessLight
}

internal fun passColorScheme(darkTheme: Boolean) = if (darkTheme) DarkColors else LightColors

private val PassShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(7.dp),
    medium = RoundedCornerShape(8.dp),
    large = RoundedCornerShape(10.dp),
    extraLarge = RoundedCornerShape(16.dp)
)

private fun textStyle(size: Int, lineHeight: Int, weight: FontWeight = FontWeight.Normal) =
    TextStyle(fontSize = size.sp, lineHeight = lineHeight.sp, fontWeight = weight)

private val PassTypography = Typography(
    headlineMedium = textStyle(28, 34, FontWeight.Bold),
    headlineSmall = textStyle(24, 30, FontWeight.SemiBold),
    titleLarge = textStyle(20, 26, FontWeight.SemiBold),
    titleMedium = textStyle(16, 22, FontWeight.SemiBold),
    titleSmall = textStyle(14, 20, FontWeight.SemiBold),
    bodyLarge = textStyle(16, 22),
    bodyMedium = textStyle(14, 20),
    bodySmall = textStyle(12, 16),
    labelLarge = textStyle(14, 20, FontWeight.SemiBold),
    labelMedium = textStyle(12, 16, FontWeight.Medium),
    labelSmall = textStyle(11, 14, FontWeight.Medium)
)

@Composable
fun PassTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = passColorScheme(darkTheme),
        shapes = PassShapes,
        typography = PassTypography,
        content = content
    )
}
