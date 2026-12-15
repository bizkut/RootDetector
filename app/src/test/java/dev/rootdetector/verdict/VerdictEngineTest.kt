package dev.rootdetector.verdict

import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.CheckState
import dev.rootdetector.model.Confidence
import org.junit.Assert.assertEquals
import org.junit.Test

class VerdictEngineTest {
    private fun result(
        id: CheckId,
        state: CheckState,
        confidence: Confidence = Confidence.MEDIUM,
        summary: String = id.title,
    ) = CheckResult(id, state, confidence, summary)

    @Test
    fun activeRootGrantConfirmsRoot() {
        val verdict = VerdictEngine.evaluate(
            listOf(
                result(CheckId.ACTIVE_ROOT, CheckState.DETECTED, Confidence.DIRECT),
                result(CheckId.SU_BINARY_PATHS, CheckState.NO_FINDING, Confidence.STRONG),
            ),
        )
        assertEquals(VerdictLevel.ROOT_CONFIRMED, verdict.level)
    }

    @Test
    fun strongRootImplementationSignalIsReported() {
        val verdict = VerdictEngine.evaluate(
            listOf(
                result(CheckId.ACTIVE_ROOT, CheckState.UNAVAILABLE),
                result(CheckId.SU_BINARY_PATHS, CheckState.DETECTED, Confidence.STRONG),
            ),
        )
        assertEquals(VerdictLevel.ROOT_IMPLEMENTATION, verdict.level)
    }

    @Test
    fun singleMediumSignalStaysSuspicious() {
        val verdict = VerdictEngine.evaluate(
            listOf(result(CheckId.SU_BINARY_PATHS, CheckState.DETECTED, Confidence.MEDIUM)),
        )
        assertEquals(VerdictLevel.SUSPICIOUS_CONFIG, verdict.level)
    }

    @Test
    fun installedManagerAloneIsNotImplementation() {
        val verdict = VerdictEngine.evaluate(
            listOf(
                result(CheckId.KERNELSU_MANAGER, CheckState.DETECTED, Confidence.MEDIUM),
                result(CheckId.KERNELSU_SIGNATURE, CheckState.DETECTED, Confidence.MEDIUM),
            ),
        )
        assertEquals(VerdictLevel.SUSPICIOUS_CONFIG, verdict.level)
    }

    @Test
    fun twoMediumSignalsFromDifferentFamiliesCorroborate() {
        val verdict = VerdictEngine.evaluate(
            listOf(
                result(CheckId.KERNELSU_TRACES, CheckState.DETECTED, Confidence.MEDIUM),
                result(CheckId.APATCH_TRACES, CheckState.DETECTED, Confidence.MEDIUM),
            ),
        )
        assertEquals(VerdictLevel.ROOT_IMPLEMENTATION, verdict.level)
    }

    @Test
    fun weakSignalIsNotPromotedToImplementation() {
        val verdict = VerdictEngine.evaluate(
            listOf(
                result(CheckId.SU_ON_PATH, CheckState.DETECTED, Confidence.WEAK),
                result(CheckId.MAGISK_FILES, CheckState.NO_FINDING),
            ),
        )
        assertEquals(VerdictLevel.SUSPICIOUS_CONFIG, verdict.level)
    }

    @Test
    fun contextOnlyBuildFindingStaysSuspicious() {
        val verdict = VerdictEngine.evaluate(
            listOf(result(CheckId.BUILD_SECURITY, CheckState.DETECTED, Confidence.CONTEXT_ONLY)),
        )
        assertEquals(VerdictLevel.SUSPICIOUS_CONFIG, verdict.level)
    }

    @Test
    fun hookingIsIntegrityCompromise() {
        val verdict = VerdictEngine.evaluate(
            listOf(result(CheckId.HOOK_FRAMEWORK, CheckState.DETECTED, Confidence.STRONG)),
        )
        assertEquals(VerdictLevel.INTEGRITY_COMPROMISED, verdict.level)
    }

    @Test
    fun redVerifiedBootIsCompromiseButOrangeIsSuspicious() {
        val red = VerdictEngine.evaluate(
            listOf(result(CheckId.VERIFIED_BOOT, CheckState.DETECTED, Confidence.STRONG)),
        )
        assertEquals(VerdictLevel.INTEGRITY_COMPROMISED, red.level)

        val orange = VerdictEngine.evaluate(
            listOf(result(CheckId.VERIFIED_BOOT, CheckState.DETECTED, Confidence.MEDIUM)),
        )
        assertEquals(VerdictLevel.SUSPICIOUS_CONFIG, orange.level)
    }

    @Test
    fun unavailableAndInconclusiveDoNotCountAsFindings() {
        val verdict = VerdictEngine.evaluate(
            listOf(
                result(CheckId.PLAY_INTEGRITY, CheckState.UNAVAILABLE, Confidence.CONTEXT_ONLY),
                result(CheckId.MAGISK_FILES, CheckState.INCONCLUSIVE, Confidence.WEAK),
                result(CheckId.SELINUX, CheckState.NO_FINDING, Confidence.STRONG),
            ),
        )
        assertEquals(VerdictLevel.NO_INDICATORS, verdict.level)
        assertEquals(1, verdict.unavailable)
        assertEquals(1, verdict.inconclusive)
        assertEquals(0, verdict.detected)
    }

    @Test
    fun answeredKernelSuSupercallIsRootImplementation() {
        val verdict = VerdictEngine.evaluate(
            listOf(
                result(CheckId.KSU_SUPERCALL, CheckState.DETECTED, Confidence.STRONG),
                result(CheckId.SELINUX, CheckState.NO_FINDING, Confidence.STRONG),
            ),
        )
        assertEquals(VerdictLevel.ROOT_IMPLEMENTATION, verdict.level)
    }

    @Test
    fun weakInstrumentationSignalIsContextNotCompromise() {
        val verdict = VerdictEngine.evaluate(
            listOf(result(CheckId.FRIDA, CheckState.DETECTED, Confidence.WEAK)),
        )
        assertEquals(VerdictLevel.SUSPICIOUS_CONFIG, verdict.level)
    }

    @Test
    fun emulatorIndicatorsAreContextNotRoot() {
        val verdict = VerdictEngine.evaluate(
            listOf(result(CheckId.EMULATOR, CheckState.DETECTED, Confidence.CONTEXT_ONLY)),
        )
        assertEquals(VerdictLevel.SUSPICIOUS_CONFIG, verdict.level)
    }

    @Test
    fun attachedDebuggerIsTamperingContextNotIntegrityCompromise() {
        val verdict = VerdictEngine.evaluate(
            listOf(result(CheckId.SELF_INTEGRITY, CheckState.DETECTED, Confidence.MEDIUM)),
        )
        assertEquals(VerdictLevel.SUSPICIOUS_CONFIG, verdict.level)
    }

    @Test
    fun failedCheckMakesScanIncomplete() {
        val verdict = VerdictEngine.evaluate(
            listOf(
                result(CheckId.FRIDA, CheckState.ERROR, Confidence.CONTEXT_ONLY),
                result(CheckId.SELINUX, CheckState.NO_FINDING),
            ),
        )
        assertEquals(VerdictLevel.INCOMPLETE, verdict.level)
        assertEquals(1, verdict.errors)
    }
}
