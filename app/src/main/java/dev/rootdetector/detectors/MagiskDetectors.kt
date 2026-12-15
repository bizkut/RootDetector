package dev.rootdetector.detectors

import android.system.OsConstants
import dev.rootdetector.catalog.RootCatalog
import dev.rootdetector.catalog.RootFamily
import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.Confidence
import dev.rootdetector.model.Evidence
import dev.rootdetector.scan.Detector
import dev.rootdetector.scan.ScanContext
import dev.rootdetector.util.PackageProbe
import dev.rootdetector.util.ProcFs
import dev.rootdetector.util.ReadResult
import dev.rootdetector.util.executableTargetExists
import dev.rootdetector.util.lstat

class MagiskManagerDetector : Detector(CheckId.MAGISK_MANAGER) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val catalog = RootCatalog.packages.filter { it.family == RootFamily.MAGISK }
        val found = catalog.mapNotNull { entry ->
            PackageProbe.find(ctx.packageManager, entry.packageName)?.let { entry to it }
        }

        if (found.isEmpty()) {
            return noFinding(
                Confidence.MEDIUM,
                "No Magisk manager package is visible.",
                limitations = listOf(
                    "Magisk supports hiding and repackaging its manager, so absence carries no weight.",
                    "Android 11+ package visibility only exposes packages named in the manifest queries.",
                ),
            )
        }

        return detected(
            Confidence.MEDIUM,
            "Magisk manager package installed.",
            evidence = found.map { (entry, app) ->
                Evidence("package", "${entry.packageName} (${entry.displayName}) ${app.versionName ?: "?"} (${app.versionCode})")
            },
            limitations = listOf(
                "An installed manager does not prove the running system was patched.",
                "A repackaged manager is invisible to this check.",
            ),
        )
    }
}

class MagiskFilesDetector : Detector(CheckId.MAGISK_FILES) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val stats = RootCatalog.magiskPaths.map { lstat(it) }
        val visible = stats.filter { it.exists }
        val sharedVisible = RootCatalog.sharedModulePaths
            .map { lstat(it) }
            .filter { it.exists }
        val denied = stats.filter {
            !it.exists && (it.errno == OsConstants.EACCES || it.errno == OsConstants.EPERM)
        }
        val envHits = RootCatalog.magiskEnvVars.filter { !System.getenv(it).isNullOrEmpty() }
        val propHits = RootCatalog.magiskProps.mapNotNull { name ->
            ctx.property(name)?.let { name to it }
        }
        val busybox = RootCatalog.busyboxPaths
            .map { lstat(it) }
            .filter { executableTargetExists(it.path) }

        val evidence = mutableListOf<Evidence>()
        visible.forEach { evidence += Evidence("stat", it.describe()) }
        sharedVisible.forEach { evidence += Evidence("stat", it.describe()) }
        envHits.forEach { evidence += Evidence("env", it) }
        propHits.forEach { (name, value) -> evidence += Evidence(name, value) }
        busybox.forEach { evidence += Evidence("busybox", it.describe()) }

        return when {
            visible.isNotEmpty() -> detected(
                Confidence.STRONG,
                "${visible.size} Magisk path(s) are visible to this app.",
                evidence = evidence,
                limitations = listOf("A leftover directory can remain after uninstalling Magisk."),
            )

            sharedVisible.isNotEmpty() -> detected(
                Confidence.MEDIUM,
                "A root module directory is visible; Magisk, KernelSU and APatch share it.",
                evidence = evidence,
                limitations = listOf(
                    "The module directory identifies a module system, not which root family owns it.",
                ),
            )

            envHits.isNotEmpty() || propHits.isNotEmpty() -> detected(
                Confidence.MEDIUM,
                "Magisk environment variables or properties are present.",
                evidence = evidence,
                limitations = listOf(
                    "These names can be set by unrelated tooling; corroborate with another family before concluding root.",
                ),
            )

            busybox.isNotEmpty() -> detected(
                Confidence.WEAK,
                "An executable BusyBox is present, a common root companion.",
                evidence = evidence,
                limitations = listOf(
                    "BusyBox alone is not root; some ROMs and terminal apps ship it.",
                ),
            )

            denied.isNotEmpty() -> inconclusive(
                Confidence.WEAK,
                "Magisk paths are not readable; /data/adb is normally invisible to apps.",
                evidence = denied.map { Evidence("stat", it.describe()) },
                limitations = listOf(
                    "Permission denial is expected both on rooted and unrooted devices, so it proves nothing either way.",
                ),
            )

            else -> noFinding(
                Confidence.MEDIUM,
                "None of the ${RootCatalog.magiskPaths.size} Magisk paths exist.",
                limitations = listOf("Magisk can hide files per app and from unprivileged processes."),
            )
        }
    }
}

class MagiskMountsDetector : Detector(CheckId.MAGISK_MOUNTS) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val systemMountPoints = setOf(
            "/system", "/vendor", "/product", "/system_ext", "/odm",
            "/system_dlkm", "/vendor_dlkm",
        )

        // /debug_ramdisk alone is a normal Android 11+ tmpfs. Module directories are
        // shared with KernelSU/APatch, so they are reported family-neutral.
        val magiskMounts = ctx.mounts.filter { entry ->
            entry.source.contains("/data/adb/magisk") ||
                entry.source.equals("magisk", ignoreCase = true) ||
                entry.fsType.equals("magisk", ignoreCase = true) ||
                entry.superOptions.contains("magisk", ignoreCase = true)
        }
        val sharedModuleMounts = ctx.mounts.filter { entry ->
            entry.source.contains("/data/adb/modules") ||
                entry.root.contains("/data/adb/modules") ||
                entry.superOptions.contains("/data/adb/modules")
        }
        val overlays = ctx.mounts.filter { it.isOverlay && it.mountPoint in systemMountPoints }

        return when {
            magiskMounts.isNotEmpty() -> detected(
                Confidence.STRONG,
                "Magisk-labeled mounts are visible in this app's mount table.",
                evidence = magiskMounts.take(8).map {
                    Evidence("mountinfo", "${it.mountPoint} ← ${it.source.ifEmpty { it.fsType }} (${it.options})")
                },
                limitations = listOf("Magisk can move or hide mounts per app with its mount namespace."),
            )

            sharedModuleMounts.isNotEmpty() -> detected(
                Confidence.MEDIUM,
                "A root module mount is visible; the module directory is shared across root families.",
                evidence = sharedModuleMounts.take(8).map {
                    Evidence("mountinfo", "${it.mountPoint} ← ${it.source.ifEmpty { it.fsType }} (${it.options})")
                },
                limitations = listOf("This identifies a module system, not which root family owns it."),
            )

            overlays.isNotEmpty() -> detected(
                Confidence.MEDIUM,
                "System partitions are replaced by an overlay filesystem.",
                evidence = overlays.take(8).map {
                    Evidence("mountinfo", "${it.mountPoint} ← ${it.source.ifEmpty { it.fsType }} (${it.fsType})")
                },
                limitations = listOf(
                    "Overlays can also come from OEM or virtualization features; verify with another layer.",
                ),
            )

            else -> noFinding(
                Confidence.MEDIUM,
                "No module or overlay mounts over system partitions.",
                evidence = listOf(Evidence("mountinfo", "${ctx.mounts.size} entries parsed")),
                limitations = listOf("Magisk hides mounts from unprivileged apps with DenyList or similar."),
            )
        }
    }
}

class ZygiskDetector : Detector(CheckId.ZYGISK_MAPS) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val maps = when (val result = ProcFs.read("/proc/self/maps", 2 * 1024 * 1024)) {
            is ReadResult.Ok -> result.text
            else -> return unavailable("This app's memory map could not be read: ${ProcFs.describeFailure(result)}")
        }

        val tokens = RootCatalog.mapTokens.getValue("magisk")
        val hits = maps.lineSequence()
            .filter { line -> tokens.any { token -> line.contains(token, ignoreCase = true) } }
            .take(10)
            .toList()

        if (hits.isEmpty()) {
            return noFinding(
                Confidence.MEDIUM,
                "No Zygisk or Magisk library is mapped into this app.",
                limitations = listOf(
                    "Zygisk can unload or rename itself after the app starts and can skip selected processes.",
                ),
            )
        }

        return detected(
            Confidence.STRONG,
            "Zygisk/Magisk code is mapped into this app's process.",
            evidence = hits.map { Evidence("/proc/self/maps", it.trim().take(200)) },
            limitations = listOf(
                "Injection proves a Magisk-family framework is active for this process, not that root was granted.",
            ),
        )
    }
}
