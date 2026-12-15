package dev.rootdetector.detectors

import dev.rootdetector.catalog.RootCatalog
import dev.rootdetector.catalog.RootFamily
import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.Confidence
import dev.rootdetector.model.Evidence
import dev.rootdetector.scan.Detector
import dev.rootdetector.scan.ScanContext
import dev.rootdetector.util.PackageProbe

/**
 * App-list hiding tools (HMA-OSS, HMA, RootCloak) hide packages from other apps.
 * Presence is context; it is not root evidence and does not mean this app is in scope.
 */
class HidingToolsDetector : Detector(CheckId.HIDING_TOOLS) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val catalog = RootCatalog.packages.filter { it.family == RootFamily.HIDING }
        val found = catalog.mapNotNull { entry ->
            PackageProbe.find(ctx.packageManager, entry.packageName)?.let { entry to it }
        }

        if (found.isEmpty()) {
            return noFinding(
                Confidence.MEDIUM,
                "None of ${catalog.size} declared app-list hiding tools is visible.",
                limitations = listOf(
                    "A hiding tool can hide its own package, and Android 11+ visibility only exposes declared packages.",
                ),
            )
        }

        return detected(
            Confidence.MEDIUM,
            "${found.size} app-list hiding tool(s) installed.",
            evidence = found.map { (entry, app) ->
                Evidence("package", "${entry.packageName} (${entry.displayName}) ${app.versionName ?: "?"} (${app.versionCode})")
            },
            limitations = listOf(
                "A hiding tool is context, not root evidence.",
                "HMA hides package queries only for target apps in its own scope; this app may not be configured.",
            ),
        )
    }
}
