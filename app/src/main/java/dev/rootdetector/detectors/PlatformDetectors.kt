package dev.rootdetector.detectors

import android.os.Build
import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.Confidence
import dev.rootdetector.model.Evidence
import dev.rootdetector.scan.Detector
import dev.rootdetector.scan.ScanContext
import dev.rootdetector.util.MountEntry
import dev.rootdetector.util.ProcFs
import dev.rootdetector.util.ReadResult
import dev.rootdetector.util.readLimited
import java.util.concurrent.TimeUnit

class VerifiedBootDetector : Detector(CheckId.VERIFIED_BOOT) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val state = ctx.property("ro.boot.verifiedbootstate")?.lowercase()
        val deviceState = ctx.property("ro.boot.vbmeta.device_state")?.lowercase()
        val flashLocked = ctx.property("ro.boot.flash.locked")
        val verityMode = ctx.property("ro.boot.veritymode")?.lowercase()

        val evidence = buildList {
            state?.let { add(Evidence("ro.boot.verifiedbootstate", it)) }
            deviceState?.let { add(Evidence("ro.boot.vbmeta.device_state", it)) }
            flashLocked?.let { add(Evidence("ro.boot.flash.locked", it)) }
            verityMode?.let { add(Evidence("ro.boot.veritymode", it)) }
        }
        val unlocked = deviceState == "unlocked" || flashLocked == "0"
        val verityOff = verityMode == "disabled"

        return when (state) {
            "green" -> when {
                unlocked -> detected(
                    Confidence.MEDIUM,
                    "Verified Boot reports green, but the bootloader reports an unlocked device.",
                    evidence = evidence,
                    limitations = listOf(LOCAL_PROP_LIMITATION),
                )
                verityOff -> detected(
                    Confidence.MEDIUM,
                    "Verified Boot is green but dm-verity is disabled.",
                    evidence = evidence,
                    limitations = listOf(LOCAL_PROP_LIMITATION),
                )
                else -> noFinding(
                    Confidence.STRONG,
                    "Verified Boot reports green: partition verification passed. " +
                        "Bootloader lock state was not independently reported.",
                    evidence = evidence,
                    limitations = listOf(
                        LOCAL_PROP_LIMITATION,
                        "Only the properties the device exposes are evaluated; green alone does not prove the lock state.",
                    ),
                )
            }

            "yellow" -> detected(
                Confidence.MEDIUM,
                "Verified Boot uses a custom root of trust (yellow state).",
                evidence = evidence,
                limitations = listOf("A user-installed key can be legitimate but is not the OEM's verified image."),
            )

            "orange" -> detected(
                Confidence.MEDIUM,
                "Bootloader is unlocked or the loaded image is not OEM-signed (orange state).",
                evidence = evidence,
                limitations = listOf(
                    "An unlocked bootloader allows flashing root but does not prove that root is installed.",
                    LOCAL_PROP_LIMITATION,
                ),
            )

            "red" -> detected(
                Confidence.STRONG,
                "Verified Boot failed: the loaded software is not verified (red state).",
                evidence = evidence,
                limitations = listOf("Verification failure indicates tampering or corruption, not necessarily an installed root manager."),
            )

            null -> when {
                unlocked -> detected(
                    Confidence.MEDIUM,
                    "Bootloader reports the device as unlocked; Verified Boot state is not exposed.",
                    evidence = evidence,
                    limitations = listOf(LOCAL_PROP_LIMITATION),
                )
                verityOff -> detected(
                    Confidence.MEDIUM,
                    "dm-verity is disabled and Verified Boot state is not exposed.",
                    evidence = evidence,
                    limitations = listOf(LOCAL_PROP_LIMITATION),
                )
                else -> inconclusive(
                    Confidence.WEAK,
                    "Verified Boot state is not exposed by this device.",
                    evidence = evidence,
                    limitations = listOf("Some OEMs omit these properties or expose different names."),
                )
            }

            else -> inconclusive(
                Confidence.WEAK,
                "Unrecognized Verified Boot state \"$state\".",
                evidence = evidence,
                limitations = listOf(LOCAL_PROP_LIMITATION),
            )
        }
    }

    private companion object {
        const val LOCAL_PROP_LIMITATION = "Boot properties are read locally and can be rewritten by a compromised system."
    }
}

class BuildSecurityDetector : Detector(CheckId.BUILD_SECURITY) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val tags = Build.TAGS.orEmpty()
        val type = Build.TYPE.orEmpty()
        val secure = ctx.property("ro.secure")
        val debuggable = ctx.property("ro.debuggable")

        val findings = buildList {
            if (tags.contains("test-keys")) add(Evidence("Build.TAGS", tags))
            if (type == "eng" || type == "userdebug") add(Evidence("Build.TYPE", type))
            if (secure != null && secure != "1") add(Evidence("ro.secure", secure))
            if (debuggable == "1") add(Evidence("ro.debuggable", debuggable))
        }

        if (findings.isEmpty()) {
            return noFinding(
                Confidence.STRONG,
                "Release build (${type.ifEmpty { "unknown" }}) with secure properties.",
                evidence = listOf(
                    Evidence("Build.TAGS", tags.ifEmpty { "(empty)" }),
                    Evidence("ro.secure", secure ?: "not set"),
                ),
                limitations = listOf("Build properties describe the image, not whether root is installed."),
            )
        }

        return detected(
            Confidence.CONTEXT_ONLY,
            "Engineering build or insecure security properties.",
            evidence = findings,
            limitations = listOf(
                "A custom ROM or engineering build is not root by itself.",
                "These properties are contextual and never sufficient to conclude root.",
            ),
        )
    }
}

class SelinuxDetector : Detector(CheckId.SELINUX) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val fileValue = when (val result = ProcFs.read("/sys/fs/selinux/enforce", 64)) {
            is ReadResult.Ok -> result.text.trim()
            else -> null
        }
        val getenforce = runGetenforce()

        val evidence = buildList {
            add(Evidence("/sys/fs/selinux/enforce", fileValue ?: "unreadable"))
            getenforce?.let { add(Evidence("getenforce", it)) }
        }

        val filePermissive = fileValue == "0"
        val toolPermissive = getenforce.equals("Permissive", ignoreCase = true) ||
            getenforce.equals("Disabled", ignoreCase = true)
        val toolEnforcing = getenforce.equals("Enforcing", ignoreCase = true)
        val mismatch = (fileValue == "1" && toolPermissive) || (filePermissive && toolEnforcing)

        return when {
            mismatch -> detected(
                Confidence.STRONG,
                "SELinux reports conflicting states: file says \"$fileValue\", getenforce says \"$getenforce\".",
                evidence = evidence,
                limitations = listOf("A contradiction indicates hooking or spoofing; the true kernel state is unknown."),
            )

            filePermissive || toolPermissive -> detected(
                Confidence.MEDIUM,
                "SELinux is permissive or disabled.",
                evidence = evidence,
                limitations = listOf("Permissive SELinux weakens the sandbox but does not by itself prove root."),
            )

            fileValue == "1" && toolEnforcing -> noFinding(
                Confidence.STRONG,
                "SELinux is enforcing.",
                evidence = evidence,
            )

            else -> inconclusive(
                Confidence.WEAK,
                "SELinux state could not be determined.",
                evidence = evidence,
                limitations = listOf("The SELinux filesystem may be unmounted or hidden from this app."),
            )
        }
    }

    private suspend fun runGetenforce(): String? = try {
        val process = ProcessBuilder("/system/bin/getenforce").redirectErrorStream(true).start()
        val finished = process.waitFor(3, TimeUnit.SECONDS)
        if (!finished) {
            process.destroyForcibly()
            null
        } else {
            process.inputStream.use { it.readLimited(1024) }.trim().takeIf { it.isNotEmpty() }
        }
    } catch (t: Throwable) {
        null
    }
}

class PartitionMountsDetector : Detector(CheckId.PARTITION_MOUNTS) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val targets = listOf("/system", "/vendor", "/product", "/system_ext", "/odm", "/system_dlkm", "/vendor_dlkm")
        val latest = mutableMapOf<String, MountEntry>()
        for (entry in ctx.mounts) {
            if (entry.mountPoint in targets) latest[entry.mountPoint] = entry
        }

        val writable = latest.values.filter { it.isReadWrite }
        val overlays = latest.values.filter { it.isOverlay }

        val evidence = latest.values.map {
            Evidence("mountinfo", "${it.mountPoint} ${it.fsType} ${it.options} ← ${it.source.ifEmpty { "-" }}")
        }

        return when {
            writable.isNotEmpty() -> detected(
                Confidence.MEDIUM,
                "${writable.size} protected partition(s) mounted read-write: ${writable.joinToString { it.mountPoint }}.",
                evidence = evidence,
                limitations = listOf(
                    "Read-write system mounts require an unlocked bootloader and are typical of root, but the mount table is local and spoofable.",
                ),
            )

            overlays.isNotEmpty() -> detected(
                Confidence.MEDIUM,
                "System partition(s) are served by an overlay filesystem.",
                evidence = evidence,
                limitations = listOf("Overlays can come from OEM features or virtualization; confirm with another layer."),
            )

            else -> noFinding(
                Confidence.STRONG,
                "All inspected system partitions are mounted read-only.",
                evidence = evidence,
                limitations = listOf(
                    "\"/\" is not inspected because rootfs options are not comparable across devices.",
                ),
            )
        }
    }
}

class PlatformContextDetector : Detector(CheckId.PLATFORM_CONTEXT) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val release = Build.VERSION.RELEASE.orEmpty()
        val patch = Build.VERSION.SECURITY_PATCH.orEmpty()
        val evidence = listOf(
            Evidence("Android", "${release.ifEmpty { "?" }} (API ${Build.VERSION.SDK_INT})"),
            Evidence("Security patch", patch.ifEmpty { "not reported" }),
            Evidence("ABI", Build.SUPPORTED_ABIS.joinToString(", ")),
        )

        return noFinding(
            Confidence.CONTEXT_ONLY,
            "Android $release (API ${Build.VERSION.SDK_INT}), patch ${patch.ifEmpty { "unknown" }}.",
            evidence = evidence,
            limitations = listOf("Recorded to interpret other results; it is not a root signal."),
        )
    }
}
