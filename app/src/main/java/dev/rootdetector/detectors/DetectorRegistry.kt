package dev.rootdetector.detectors

import dev.rootdetector.model.CheckId
import dev.rootdetector.scan.Detector

object DetectorRegistry {
    /** Order is the checklist order; categories group these rows. */
    val detectors: List<Detector> = listOf(
        ActiveRootDetector(),
        SuBinaryDetector(),
        SuOnPathDetector(),
        RootManagerPackageDetector(),
        RootDaemonSocketDetector(),
        MagiskManagerDetector(),
        MagiskFilesDetector(),
        MagiskMountsDetector(),
        ZygiskDetector(),
        KernelSuManagerDetector(),
        ManagerSignatureDetector(),
        KsuSupercallDetector(),
        KernelSuTraceDetector(),
        APatchManagerDetector(),
        APatchTraceDetector(),
        VerifiedBootDetector(),
        BuildSecurityDetector(),
        SelinuxDetector(),
        PartitionMountsDetector(),
        PlatformContextDetector(),
        EmulatorDetector(),
        DeveloperModeDetector(),
        HidingToolsDetector(),
        HookFrameworkDetector(),
        FridaDetector(),
        NamespaceDiffDetector(),
        SelfIntegrityDetector(),
        PlayIntegrityDetector(),
        KeyAttestationDetector(),
    )

    val ids: List<CheckId> = detectors.map { it.id }
}
