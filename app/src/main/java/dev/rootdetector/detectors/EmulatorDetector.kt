package dev.rootdetector.detectors

import dev.rootdetector.catalog.RootCatalog
import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.Confidence
import dev.rootdetector.model.Evidence
import dev.rootdetector.scan.Detector
import dev.rootdetector.scan.ScanContext
import dev.rootdetector.util.lstat

/**
 * Banking apps treat emulators as a risk signal, but an emulator is not root.
 * This row is context only and never contributes to a root verdict.
 */
class EmulatorDetector : Detector(CheckId.EMULATOR) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val evidence = mutableListOf<Evidence>()

        if (ctx.property("ro.kernel.qemu") == "1") {
            evidence += Evidence("ro.kernel.qemu", "1")
        }
        val hardware = ctx.property("ro.hardware")?.lowercase()
        if (hardware != null && hardware in EMULATOR_HARDWARE) {
            evidence += Evidence("ro.hardware", hardware)
        }
        val characteristics = ctx.property("ro.build.characteristics")
        if (characteristics?.contains("emulator", ignoreCase = true) == true) {
            evidence += Evidence("ro.build.characteristics", characteristics)
        }

        RootCatalog.emulatorPaths.map { lstat(it) }.filter { it.exists }.take(10)
            .forEach { evidence += Evidence("stat", it.describe()) }

        if (evidence.isEmpty()) {
            return noFinding(
                Confidence.MEDIUM,
                "No QEMU/VM properties, device nodes or vendor VM files.",
                limitations = listOf("Hardware-level emulation without these markers is not covered."),
            )
        }

        return detected(
            Confidence.CONTEXT_ONLY,
            "Emulator or VM indicators are present.",
            evidence = evidence,
            limitations = listOf(
                "An emulator can run a stock, unrooted image; this is risk context, not root evidence.",
                "Cloud phones and VM-based app streaming can trip the same markers.",
            ),
        )
    }

    private companion object {
        val EMULATOR_HARDWARE = setOf("goldfish", "ranchu", "vbox86", "qemu")
    }
}
