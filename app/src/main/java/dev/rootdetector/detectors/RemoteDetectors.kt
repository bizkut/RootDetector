package dev.rootdetector.detectors

import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.scan.Detector
import dev.rootdetector.scan.ScanContext

/**
 * Placeholder-free honest state: these checks need infrastructure this build does not have.
 * They are reported as unavailable instead of pretending to be a negative result.
 */
class PlayIntegrityDetector : Detector(CheckId.PLAY_INTEGRITY) {
    override suspend fun detect(ctx: ScanContext): CheckResult = unavailable(
        "Not configured: Play Integrity requires a verification backend bound to a Play Console project.",
        limitations = listOf(
            "A locally decoded verdict would not be trustworthy, so this check is disabled until a backend verifies it.",
            "Once configured, a missing MEETS_DEVICE_INTEGRITY verdict indicates compromise, not a named root method.",
        ),
    )
}

class KeyAttestationDetector : Detector(CheckId.KEY_ATTESTATION) {
    override suspend fun detect(ctx: ScanContext): CheckResult = unavailable(
        "Not configured: key attestation must be validated on a trusted server, not on this device.",
        limitations = listOf(
            "The certificate chain, Google roots, revocation status and challenge freshness need backend verification.",
            "Unsupported hardware or a non-Google chain must remain inconclusive, not be reported as root.",
        ),
    )
}
