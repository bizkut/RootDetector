package dev.rootdetector.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val LightColors = lightColorScheme(
    primary = Color(0xFF00696E),
    onPrimary = Color.White,
    secondary = Color(0xFF4A6365),
    tertiary = Color(0xFF5B5B7E),
    background = Color(0xFFF6FAFA),
    surface = Color(0xFFF6FAFA),
    surfaceVariant = Color(0xFFDAE4E4),
    onSurfaceVariant = Color(0xFF3F4949),
    error = Color(0xFFB3261E),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF4FD8DF),
    onPrimary = Color(0xFF003739),
    secondary = Color(0xFFB1CCCD),
    tertiary = Color(0xFFC4C3EA),
    background = Color(0xFF0E1414),
    surface = Color(0xFF0E1414),
    surfaceVariant = Color(0xFF3F4949),
    onSurfaceVariant = Color(0xFFBEC9C8),
    error = Color(0xFFF2B8B5),
)

@Composable
fun RootCheckTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content,
    )
}
