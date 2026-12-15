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
import dev.rootdetector.util.ProcFs
import dev.rootdetector.util.ReadResult
import dev.rootdetector.util.lstat
import java.io.File

class KernelSuManagerDetector : Detector(CheckId.KERNELSU_MANAGER) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val catalog = RootCatalog.packages.filter { it.family == RootFamily.KERNELSU }
        val found = catalog.mapNotNull { entry ->
            PackageProbe.find(ctx.packageManager, entry.packageName)?.let { entry to it }
        }

        if (found.isEmpty()) {
            return noFinding(
                Confidence.MEDIUM,
                "No KernelSU manager package is visible.",
                limitations = listOf(
                    "KernelSU works in kernel space; its manager can be hidden or absent while the kernel patch is active.",
                    "Android 11+ package visibility only exposes packages named in the manifest queries.",
                ),
            )
        }

        return detected(
            Confidence.MEDIUM,
            "KernelSU manager package installed.",
            evidence = found.map { (entry, app) ->
                Evidence("package", "${entry.packageName} (${entry.displayName}) ${app.versionName ?: "?"} (${app.versionCode})")
            },
            limitations = listOf("An installed manager does not prove a patched kernel is running."),
        )
    }
}

class KernelSuTraceDetector : Detector(CheckId.KERNELSU_TRACES) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val evidence = mutableListOf<Evidence>()
        var denied = 0

        val kernelVersion = ProcFs.read("/proc/version")
        when (kernelVersion) {
            is ReadResult.Ok -> if (kernelVersion.text.contains("kernelsu", ignoreCase = true)) {
                evidence += Evidence("/proc/version", kernelVersion.text.trim().take(200))
            }
            ReadResult.Denied -> denied++
            else -> Unit
        }

        val modules = ProcFs.read("/proc/modules")
        when (modules) {
            is ReadResult.Ok -> modules.text.lineSequence()
                .filter { it.contains("kernelsu", ignoreCase = true) || it.startsWith("ksud") }
                .take(5)
                .forEach { evidence += Evidence("/proc/modules", it.trim().take(160)) }
            ReadResult.Denied -> denied++
            else -> Unit
        }

        runCatching { File("/sys/module").list() }
            .getOrNull()
            ?.filter { it.contains("kernelsu", ignoreCase = true) || it == "ksud" }
            ?.take(5)
            ?.forEach { evidence += Evidence("/sys/module", it) }

        val visiblePaths = RootCatalog.kernelSuPaths.map { lstat(it) }.filter { it.exists }
        visiblePaths.forEach { evidence += Evidence("stat", it.describe()) }

        ctx.mounts.filter { entry ->
            entry.superOptions.contains("/data/adb/ksu") ||
                entry.source.contains("/data/adb/ksu") ||
                entry.root.contains("/data/adb/ksu")
        }.take(5).forEach {
            evidence += Evidence("mountinfo", "${it.mountPoint} ← ${it.source.ifEmpty { it.fsType }}")
        }

        return when {
            evidence.isNotEmpty() -> detected(
                Confidence.MEDIUM,
                "KernelSU markers are present in kernel or filesystem data.",
                evidence = evidence,
                limitations = listOf(
                    "These markers are strings exposed by a kernel build; forks may rename them.",
                    "Kernel-integrity results cannot be trusted when the kernel itself is modified.",
                ),
            )

            denied > 0 -> inconclusive(
                Confidence.WEAK,
                "Kernel and module data are not readable, so no KernelSU lookup was possible.",
                limitations = listOf("KernelSU hides itself from unprivileged processes by design."),
            )

            else -> noFinding(
                Confidence.WEAK,
                "No KernelSU markers in readable kernel data.",
                limitations = listOf("KernelSU is built into the kernel and normally leaves no user-visible trace."),
            )
        }
    }
}

class APatchManagerDetector : Detector(CheckId.APATCH_MANAGER) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val catalog = RootCatalog.packages.filter { it.family == RootFamily.APATCH }
        val found = catalog.mapNotNull { entry ->
            PackageProbe.find(ctx.packageManager, entry.packageName)?.let { entry to it }
        }

        if (found.isEmpty()) {
            return noFinding(
                Confidence.MEDIUM,
                "No APatch manager package is visible.",
                limitations = listOf(
                    "APatch can hide its manager; absence is not evidence of a clean kernel.",
                ),
            )
        }

        return detected(
            Confidence.MEDIUM,
            "APatch manager package installed.",
            evidence = found.map { (entry, app) ->
                Evidence("package", "${entry.packageName} (${entry.displayName}) ${app.versionName ?: "?"} (${app.versionCode})")
            },
            limitations = listOf("An installed manager does not prove the kernel is patched."),
        )
    }
}

class APatchTraceDetector : Detector(CheckId.APATCH_TRACES) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val evidence = mutableListOf<Evidence>()
        var denied = 0

        // "kpm" alone is too generic for module/version text; APatch-specific names stay.
        val tokens = listOf("apatch", "kpatch")

        val kernelVersion = ProcFs.read("/proc/version")
        when (kernelVersion) {
            is ReadResult.Ok -> if (tokens.any { kernelVersion.text.contains(it, ignoreCase = true) }) {
                evidence += Evidence("/proc/version", kernelVersion.text.trim().take(200))
            }
            ReadResult.Denied -> denied++
            else -> Unit
        }

        val modules = ProcFs.read("/proc/modules")
        when (modules) {
            is ReadResult.Ok -> modules.text.lineSequence()
                .filter { line -> tokens.any { line.contains(it, ignoreCase = true) } }
                .take(5)
                .forEach { evidence += Evidence("/proc/modules", it.trim().take(160)) }
            ReadResult.Denied -> denied++
            else -> Unit
        }

        runCatching { File("/sys/module").list() }
            .getOrNull()
            ?.filter { name -> tokens.any { name.contains(it, ignoreCase = true) } }
            ?.take(5)
            ?.forEach { evidence += Evidence("/sys/module", it) }

        RootCatalog.apatchPaths.map { lstat(it) }.filter { it.exists }
            .forEach { evidence += Evidence("stat", it.describe()) }

        ctx.mounts.filter { entry ->
            entry.superOptions.contains("/data/adb/ap") ||
                entry.source.contains("/data/adb/ap") ||
                entry.root.contains("/data/adb/ap")
        }.take(5).forEach {
            evidence += Evidence("mountinfo", "${it.mountPoint} ← ${it.source.ifEmpty { it.fsType }}")
        }

        return when {
            evidence.isNotEmpty() -> detected(
                Confidence.MEDIUM,
                "APatch/KernelPatch markers are present in kernel or filesystem data.",
                evidence = evidence,
                limitations = listOf(
                    "KernelPatch patches the running kernel in memory; file and module names can be hidden or renamed.",
                ),
            )

            denied > 0 -> inconclusive(
                Confidence.WEAK,
                "Kernel data is not readable, so no APatch lookup was possible.",
                limitations = listOf("APatch is designed not to leave user-visible traces."),
            )

            else -> noFinding(
                Confidence.WEAK,
                "No APatch/KernelPatch markers in readable kernel data.",
                limitations = listOf("Kernel-space root can remove every marker this check looks for."),
            )
        }
    }
}
