package dev.rootdetector.detectors

import android.system.OsConstants
import android.util.Log
import dev.rootdetector.BuildConfig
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
import dev.rootdetector.util.readlinkOrNull

private val HIDING_LIMITATION =
    "Root managers can hide paths, packages and mounts per app; a negative result is not proof of absence."

class SuBinaryDetector : Detector(CheckId.SU_BINARY_PATHS) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val stats = RootCatalog.suPaths.map { lstat(it) }
        if (BuildConfig.DEBUG) {
            stats.forEach { stat ->
                Log.d("RootCheck", "su ${stat.path} exists=${stat.exists} errno=${stat.errnoName()}")
            }
        }
        val present = stats.filter { it.exists }
        val denied = stats.filter {
            !it.exists && (it.errno == OsConstants.EACCES || it.errno == OsConstants.EPERM)
        }
        val executable = present.filter { executableTargetExists(it.path) }
        val missing = stats.count { !it.exists && it.errno == OsConstants.ENOENT }
        val statSummary = mutableListOf(
            Evidence("su paths", "visible=${present.size}, denied=${denied.size}, missing=$missing"),
        )
        stats.firstOrNull { it.path == "/system/bin/su" }?.let { systemSu ->
            statSummary += Evidence(
                "/system/bin/su",
                if (systemSu.exists) "exists" else systemSu.errnoName(),
            )
        }

        return when {
            executable.isNotEmpty() -> detected(
                Confidence.STRONG,
                "${executable.size} executable su binary path(s) visible.",
                evidence = executable.map { stat ->
                    val target = readlinkOrNull(stat.path)?.let { " -> $it" }.orEmpty()
                    Evidence("stat", stat.describe() + target)
                } + statSummary,
                limitations = listOf(
                    HIDING_LIMITATION,
                    "A visible su path can be a decoy and does not show whether root was granted.",
                ),
            )

            present.isNotEmpty() -> detected(
                Confidence.MEDIUM,
                "su paths exist but none is executable by this app.",
                evidence = present.map { Evidence("stat", it.describe()) } + statSummary,
                limitations = listOf(HIDING_LIMITATION, "Unix mode does not prove how a root manager would answer a request."),
            )

            denied.isNotEmpty() -> inconclusive(
                Confidence.WEAK,
                "${denied.size} su path(s) could not be inspected because the parent is unreadable.",
                evidence = denied.map { Evidence("stat", it.describe()) } + statSummary,
                limitations = listOf(HIDING_LIMITATION),
            )

            else -> noFinding(
                Confidence.STRONG,
                "None of the ${RootCatalog.suPaths.size} documented su paths exist.",
                evidence = statSummary,
                limitations = listOf(HIDING_LIMITATION),
            )
        }
    }
}

class SuOnPathDetector : Detector(CheckId.SU_ON_PATH) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val pathVariable = System.getenv("PATH").orEmpty()
        val directories = pathVariable.split(':').filter { it.isNotBlank() }.distinct()
        if (directories.isEmpty()) {
            return unavailable("This process has no PATH; su lookup cannot run.")
        }

        val stats = directories.map { lstat("$it/su") }
        val present = stats.filter { it.exists }
        val executable = present.filter { executableTargetExists(it.path) }
        val denied = stats.filter {
            !it.exists && (it.errno == OsConstants.EACCES || it.errno == OsConstants.EPERM)
        }

        return when {
            executable.isNotEmpty() -> detected(
                Confidence.STRONG,
                "su is on this app's PATH.",
                evidence = executable.map { Evidence("stat", it.describe()) },
                limitations = listOf(HIDING_LIMITATION),
            )

            present.isNotEmpty() -> detected(
                Confidence.MEDIUM,
                "A non-executable su entry is on the PATH.",
                evidence = present.map { Evidence("stat", it.describe()) },
                limitations = listOf(HIDING_LIMITATION),
            )

            denied.isNotEmpty() -> inconclusive(
                Confidence.WEAK,
                "Some PATH directories are unreadable.",
                evidence = denied.map { Evidence("stat", it.describe()) },
                limitations = listOf(HIDING_LIMITATION),
            )

            else -> noFinding(
                Confidence.STRONG,
                "No su entry in ${directories.size} PATH directories.",
                evidence = listOf(Evidence("PATH", pathVariable)),
                limitations = listOf(HIDING_LIMITATION),
            )
        }
    }
}

class RootManagerPackageDetector : Detector(CheckId.ROOT_MANAGER_PACKAGES) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val catalog = RootCatalog.packages.filter { it.family == RootFamily.LEGACY }
        val found = catalog.mapNotNull { entry ->
            PackageProbe.find(ctx.packageManager, entry.packageName)?.let { entry to it }
        }

        if (found.isEmpty()) {
            return noFinding(
                Confidence.MEDIUM,
                "None of ${catalog.size} declared legacy root manager packages is visible.",
                limitations = listOf(
                    HIDING_LIMITATION,
                    "Android 11+ package visibility only exposes packages named in the manifest queries.",
                ),
            )
        }

        return detected(
            Confidence.MEDIUM,
            "${found.size} legacy root manager package(s) installed.",
            evidence = found.map { (entry, app) ->
                Evidence("package", "${entry.packageName} (${entry.displayName}) ${app.versionName ?: "?"} (${app.versionCode})")
            },
            limitations = listOf(
                "An installed manager does not prove the device is rooted right now.",
                "Package names can be cloned or repackaged.",
            ),
        )
    }
}

class RootDaemonSocketDetector : Detector(CheckId.ROOT_DAEMON_SOCKETS) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val text = when (val result = ProcFs.read("/proc/net/unix", 256 * 1024)) {
            is ReadResult.Ok -> result.text
            ReadResult.Denied -> return inconclusive(Confidence.WEAK, "/proc/net/unix is not readable.")
            else -> return unavailable("/proc/net/unix could not be read: ${ProcFs.describeFailure(result)}")
        }

        val sockets = text.lineSequence()
            .drop(1)
            .mapNotNull { line ->
                val fields = line.trim().split(Regex("\\s+"))
                if (fields.size < 8 || fields[0].toIntOrNull() == null) null else fields[7]
            }
            .filter { it.isNotEmpty() && it != "-" }
            .toList()

        val hits = sockets.filter { socket ->
            RootCatalog.socketTokens.any { socket.contains(it, ignoreCase = true) }
        }.distinct()

        if (hits.isNotEmpty()) {
            return detected(
                Confidence.WEAK,
                "${hits.size} socket name(s) match known root daemon patterns.",
                evidence = hits.take(10).map { Evidence("/proc/net/unix", it.take(200)) },
                limitations = listOf(
                    "Socket names are strings chosen by the daemon and can be renamed.",
                    "A match is corroborating evidence, not proof of an active grant.",
                ),
            )
        }

        return noFinding(
            Confidence.WEAK,
            "No root daemon socket names among ${sockets.size} local sockets.",
            limitations = listOf(HIDING_LIMITATION),
        )
    }
}
