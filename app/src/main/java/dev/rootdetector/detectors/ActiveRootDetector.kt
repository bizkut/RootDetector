package dev.rootdetector.detectors

import dev.rootdetector.catalog.RootCatalog
import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.Confidence
import dev.rootdetector.model.Evidence
import dev.rootdetector.scan.Detector
import dev.rootdetector.scan.ScanContext
import dev.rootdetector.util.executableTargetExists
import dev.rootdetector.util.lstat
import dev.rootdetector.util.readLimited
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * The only check that can prove root: actually receive uid 0 from a root manager.
 * It is opt-in because a root manager can show a permission prompt.
 */
class ActiveRootDetector : Detector(CheckId.ACTIVE_ROOT) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        if (!ctx.allowRootProbe) {
            return unavailable(
                "Off — enable \"Request root test\" to run the su probe.",
                limitations = listOf("Disabled by default because a root manager may ask you to grant access."),
            )
        }

        val fromPaths = RootCatalog.suPaths.map { lstat(it) }
            .filter { executableTargetExists(it.path) }
        val pathDirs = (System.getenv("PATH") ?: "")
            .split(':')
            .filter { it.isNotBlank() }
            .distinct()
        val fromEnv = pathDirs.map { lstat("$it/su") }
            .filter { executableTargetExists(it.path) }
        val candidates = (fromPaths + fromEnv).map { it.path }.distinct()

        if (candidates.isEmpty()) {
            return inconclusive(
                Confidence.WEAK,
                "No su binary is exposed to this app, so a grant cannot be attempted.",
                evidence = listOf(
                    Evidence("PATH", pathDirs.joinToString(":")),
                    Evidence("su paths checked", RootCatalog.suPaths.size.toString()),
                ),
                limitations = listOf(
                    "A root manager may expose su only to allowlisted UIDs or hide it entirely.",
                    "Absence of a prompt or binary is not proof that the device is unrooted.",
                ),
            )
        }

        val evidence = mutableListOf<Evidence>()
        for (candidate in candidates) {
            val output = runSu(candidate)
            if (output == null) {
                evidence += Evidence(candidate, "no response within 3s")
                continue
            }
            val normalized = output.trim().replace(Regex("\\s+"), " ")
            val granted = Regex("(^|\\s)uid=0(\\s|$)").containsMatchIn(normalized)
            evidence += Evidence(candidate, normalized.take(200))
            if (granted) {
                return detected(
                    Confidence.DIRECT,
                    "Root manager granted uid 0 to this app.",
                    evidence = evidence,
                    limitations = listOf("Root access can be revoked at any time; this result reflects the moment of the probe."),
                )
            }
        }

        return inconclusive(
            Confidence.WEAK,
            "su did not return uid 0 (denied, hidden or unresponsive).",
            evidence = evidence,
            limitations = listOf("A denial or silent drop does not prove the device is unrooted."),
        )
    }

    private suspend fun runSu(path: String): String? = withContext(Dispatchers.IO) {
        try {
            val process = ProcessBuilder(path, "-c", "id").redirectErrorStream(true).start()
            process.outputStream.close()
            val finished = process.waitFor(3, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                return@withContext null
            }
            process.inputStream.use { it.readLimited(8 * 1024) }
        } catch (t: Throwable) {
            null
        }
    }
}
