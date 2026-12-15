package dev.rootdetector.verdict

import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.CheckState
import dev.rootdetector.model.Confidence

enum class VerdictLevel {
    ROOT_CONFIRMED,
    ROOT_IMPLEMENTATION,
    INTEGRITY_COMPROMISED,
    SUSPICIOUS_CONFIG,
    NO_INDICATORS,
    INCOMPLETE,
}

data class Verdict(
    val level: VerdictLevel,
    val headline: String,
    val detail: String,
    val detected: Int,
    val inconclusive: Int,
    val unavailable: Int,
    val errors: Int,
    val total: Int,
)

object VerdictEngine {
    private val rootImplementationIds = setOf(
        CheckId.SU_BINARY_PATHS,
        CheckId.SU_ON_PATH,
        CheckId.ROOT_MANAGER_PACKAGES,
        CheckId.ROOT_DAEMON_SOCKETS,
        CheckId.MAGISK_MANAGER,
        CheckId.MAGISK_FILES,
        CheckId.MAGISK_MOUNTS,
        CheckId.ZYGISK_MAPS,
        CheckId.KERNELSU_MANAGER,
        CheckId.KERNELSU_SIGNATURE,
        CheckId.KSU_SUPERCALL,
        CheckId.KERNELSU_TRACES,
        CheckId.APATCH_MANAGER,
        CheckId.APATCH_TRACES,
    )

    // Self-integrity describes this process (debugger, tracer), not the device,
    // so it is reported as tampering context instead of an integrity verdict.
    private val compromiseIds = setOf(
        CheckId.HOOK_FRAMEWORK,
        CheckId.FRIDA,
        CheckId.NAMESPACE_DIFF,
    )

    fun evaluate(results: List<CheckResult>): Verdict {
        val detected = results.filter { it.state == CheckState.DETECTED }
        val inconclusive = results.count { it.state == CheckState.INCONCLUSIVE }
        val unavailable = results.count { it.state == CheckState.UNAVAILABLE }
        val errors = results.count { it.state == CheckState.ERROR }

        fun verdict(level: VerdictLevel, headline: String, detail: String) = Verdict(
            level = level,
            headline = headline,
            detail = detail,
            detected = detected.size,
            inconclusive = inconclusive,
            unavailable = unavailable,
            errors = errors,
            total = results.size,
        )

        if (detected.any { it.id == CheckId.ACTIVE_ROOT }) {
            return verdict(
                VerdictLevel.ROOT_CONFIRMED,
                "Root access confirmed",
                "A root manager granted uid 0 to this app.",
            )
        }

        // A manager APK being installed, or any single medium signal, is not proof of an
        // active implementation. Strong artifacts stand alone; medium signals need a second
        // independent family to corroborate them.
        val strongRootSignals = detected.filter {
            it.id in rootImplementationIds && it.confidence.ordinal <= Confidence.STRONG.ordinal
        }
        val mediumRootSignals = detected.filter {
            it.id in rootImplementationIds && it.confidence == Confidence.MEDIUM
        }
        val corroborated = mediumRootSignals.map { it.id.category }.distinct().size >= 2
        if (strongRootSignals.isNotEmpty() || corroborated) {
            return verdict(
                VerdictLevel.ROOT_IMPLEMENTATION,
                "Root implementation detected",
                (strongRootSignals + mediumRootSignals).joinToString(" ") { it.summary },
            )
        }

        // Weak instrumentation evidence is context, not an integrity verdict.
        val compromise = detected.filter {
            (it.id in compromiseIds && it.confidence.ordinal <= Confidence.MEDIUM.ordinal) ||
                (it.id == CheckId.VERIFIED_BOOT && it.confidence.ordinal <= Confidence.STRONG.ordinal)
        }
        if (compromise.isNotEmpty()) {
            return verdict(
                VerdictLevel.INTEGRITY_COMPROMISED,
                "Device integrity compromised",
                compromise.joinToString(" ") { it.summary },
            )
        }

        if (detected.isNotEmpty()) {
            return verdict(
                VerdictLevel.SUSPICIOUS_CONFIG,
                "Suspicious configuration",
                detected.joinToString(" ") { it.summary },
            )
        }

        if (errors > 0) {
            return verdict(
                VerdictLevel.INCOMPLETE,
                "Scan incomplete",
                "$errors check(s) failed, so the result cannot be summarized.",
            )
        }

        return verdict(
            VerdictLevel.NO_INDICATORS,
            "No indicators found",
            "Every enabled check completed without a finding. This is not proof that the device is unrooted.",
        )
    }
}
