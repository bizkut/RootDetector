package dev.rootdetector.detectors

import android.os.Build
import android.provider.Settings
import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.Confidence
import dev.rootdetector.model.Evidence
import dev.rootdetector.scan.Detector
import dev.rootdetector.scan.ScanContext

/**
 * CIMB and other banking apps warn when developer options are enabled.
 * This is risk context, never a root signal.
 */
class DeveloperModeDetector : Detector(CheckId.DEVELOPER_MODE) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val resolver = ctx.app.contentResolver

        fun read(key: String): Int? = runCatching {
            Settings.Global.getInt(resolver, key, 0)
        }.getOrNull()

        val development = read(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)
        val adb = read(Settings.Global.ADB_ENABLED)
        // Settings.Global.ADB_WIFI_ENABLED is hidden from the SDK; the key is stable.
        val adbWifi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            read("adb_wifi_enabled")
        } else {
            null
        }

        val evidence = buildList {
            add(Evidence("development_settings_enabled", development?.toString() ?: "unreadable"))
            add(Evidence("adb_enabled", adb?.toString() ?: "unreadable"))
            if (adbWifi != null) add(Evidence("adb_wifi_enabled", adbWifi.toString()))
        }

        if (development == null && adb == null) {
            return unavailable(
                "Developer settings are not readable by this app.",
                evidence = evidence,
            )
        }

        val enabled = development == 1 || adb == 1 || adbWifi == 1
        if (!enabled) {
            return noFinding(
                Confidence.STRONG,
                "Developer options and ADB are disabled.",
                evidence = evidence,
            )
        }

        return detected(
            Confidence.CONTEXT_ONLY,
            "Developer options or ADB is enabled.",
            evidence = evidence,
            limitations = listOf(
                "Banks warn or restrict features when developer mode is on, but it is not root evidence.",
                "Developer mode can be toggled by the device owner at any time.",
            ),
        )
    }
}
