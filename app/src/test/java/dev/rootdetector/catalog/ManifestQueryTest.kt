package dev.rootdetector.catalog

import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Test

class ManifestQueryTest {
    @Test
    fun everyCatalogPackageIsDeclaredForPackageVisibility() {
        val manifest = manifestFile().readText()
        val missing = RootCatalog.packages
            .map { it.packageName }
            .filter { !manifest.contains("android:name=\"$it\"") }

        assertTrue(
            "Packages missing from <queries> would be invisible on Android 11+: $missing",
            missing.isEmpty(),
        )
    }

    private fun manifestFile(): File {
        val candidates = listOf(
            File("src/main/AndroidManifest.xml"),
            File("app/src/main/AndroidManifest.xml"),
        )
        return candidates.firstOrNull { it.isFile }
            ?: error("AndroidManifest.xml not found from ${File(".").absolutePath}")
    }
}
