package dev.rootdetector.detectors

import android.content.pm.PackageManager
import android.os.Build
import dev.rootdetector.catalog.ManagerSignatures
import dev.rootdetector.catalog.RootCatalog
import dev.rootdetector.catalog.RootFamily
import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.Confidence
import dev.rootdetector.model.Evidence
import dev.rootdetector.probe.KsuProbe
import dev.rootdetector.scan.Detector
import dev.rootdetector.scan.ScanContext
import dev.rootdetector.util.PackageProbe

/**
 * The KernelSU-family kernels verify their manager's APK signing certificate
 * (kernel/manager/apk_sign.c). Comparing the installed manager's certificate to
 * those keys identifies the family even after a package or label rename.
 */
class ManagerSignatureDetector : Detector(CheckId.KERNELSU_SIGNATURE) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val catalog = RootCatalog.packages.filter { it.family == RootFamily.KERNELSU }
        val evidence = mutableListOf<Evidence>()
        val matches = mutableListOf<Pair<String, RootCatalog.ManagerKey>>()
        var visible = 0
        var unreadable = 0

        for (entry in catalog) {
            PackageProbe.find(ctx.packageManager, entry.packageName) ?: continue
            visible++
            val certificate = signingCertificate(ctx.packageManager, entry.packageName)
            if (certificate == null) {
                unreadable++
                evidence += Evidence("certificate", "${entry.packageName}: unreadable")
                continue
            }
            val key = ManagerSignatures.identify(certificate)
            evidence += Evidence(
                "certificate",
                "${entry.packageName}: ${certificate.size}B sha256 ${ManagerSignatures.sha256Hex(certificate)}",
            )
            if (key != null) matches += entry.displayName to key
        }

        return when {
            matches.isNotEmpty() -> detected(
                Confidence.MEDIUM,
                "Manager certificate matches the key compiled into " +
                    matches.map { it.second.family }.distinct().joinToString(", ") + ".",
                evidence = evidence,
                limitations = listOf(
                    "Only manager package names declared in this app's manifest are queried; a repackaged manager under an unknown ID is invisible.",
                    "A match identifies the signing key the kernel trusts, not whether root is granted right now.",
                ),
            )

            visible == 0 -> noFinding(
                Confidence.MEDIUM,
                "No KernelSU-family manager package is visible, so no signing key was compared.",
                evidence = evidence,
                limitations = listOf(
                    "Android 11+ package visibility only exposes packages named in the manifest queries.",
                    "A manager can be repackaged under an unknown name or installed in another profile.",
                ),
            )

            unreadable == visible -> inconclusive(
                Confidence.WEAK,
                "Manager certificates could not be read.",
                evidence = evidence,
            )

            else -> inconclusive(
                Confidence.WEAK,
                "Visible manager package(s) do not match a known KernelSU-family signing key.",
                evidence = evidence,
                limitations = listOf(
                    "A fork or a rebuilt manager that registers its own key will not match; this is not proof of a clean device.",
                ),
            )
        }
    }

    private fun signingCertificate(packageManager: PackageManager, packageName: String): ByteArray? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            info.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
        } else {
            legacySigningCertificate(packageManager, packageName)
        }
    } catch (t: Throwable) {
        null
    }

    @Suppress("DEPRECATION")
    private fun legacySigningCertificate(packageManager: PackageManager, packageName: String): ByteArray? =
        packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
            .signatures
            ?.firstOrNull()
            ?.toByteArray()
}

internal sealed interface SupercallOutcome {
    data class Answered(val fd: Int) : SupercallOutcome
    data class Errored(val errno: Int) : SupercallOutcome
    data class Blocked(val signal: Int) : SupercallOutcome
    data object Unavailable : SupercallOutcome
}

/** Decodes the native return value: fd >= 0, -errno, or -1000-signal. */
internal fun classifySupercall(code: Int?): SupercallOutcome = when {
    code == null -> SupercallOutcome.Unavailable
    code >= 0 -> SupercallOutcome.Answered(code)
    code <= -1000 -> SupercallOutcome.Blocked(-code - 1000)
    else -> SupercallOutcome.Errored(-code)
}

class KsuSupercallDetector : Detector(CheckId.KSU_SUPERCALL) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        return when (val outcome = classifySupercall(KsuProbe.supercallFd())) {
            is SupercallOutcome.Answered -> detected(
                Confidence.STRONG,
                "The kernel answered the KernelSU supercall with a driver fd.",
                evidence = listOf(
                    Evidence("supercall", "reboot(0xDEADBEEF, 0xCAFEBABE) returned fd ${outcome.fd}"),
                ),
                limitations = listOf(
                    "An answered supercall shows KernelSU-family kernel code is loaded; it does not show root was granted.",
                    "A kernel built without the reboot hook, or one patched by a hiding layer, may not answer.",
                ),
            )

            is SupercallOutcome.Blocked -> inconclusive(
                Confidence.WEAK,
                "The probe was blocked by the platform (signal ${outcome.signal}); it never executed, so no conclusion is possible.",
                evidence = listOf(Evidence("supercall", "child killed by signal ${outcome.signal}")),
                limitations = listOf(
                    "Android seccomp traps the reboot syscall with SIGSYS on newer releases; the probe runs in a forked child so the scanner survives.",
                    "A blocked probe is not evidence of absence.",
                ),
            )

            is SupercallOutcome.Errored -> noFinding(
                Confidence.MEDIUM,
                "The KernelSU supercall was not answered (${errnoName(outcome.errno)}).",
                evidence = listOf(
                    Evidence("supercall", "reboot(0xDEADBEEF, 0xCAFEBABE) → ${errnoName(outcome.errno)}"),
                ),
                limitations = listOf(
                    "Apps lack CAP_SYS_BOOT, so stock kernels reject this call; seccomp or SELinux can also block it.",
                    "No answer is not proof of an unrooted device.",
                ),
            )

            SupercallOutcome.Unavailable -> unavailable(
                "The native supercall probe is not available for this ABI.",
                limitations = listOf("Only arm64-v8a, armeabi-v7a, x86_64 and x86 are built."),
            )
        }
    }

    private fun errnoName(errno: Int): String = when (errno) {
        1 -> "EPERM"
        13 -> "EACCES"
        22 -> "EINVAL"
        38 -> "ENOSYS"
        95 -> "EOPNOTSUPP"
        else -> "errno $errno"
    }
}
