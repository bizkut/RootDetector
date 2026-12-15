package dev.rootdetector.detectors

import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Debug
import dev.rootdetector.catalog.RootCatalog
import dev.rootdetector.catalog.RootFamily
import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.Confidence
import dev.rootdetector.model.Evidence
import dev.rootdetector.scan.Detector
import dev.rootdetector.scan.ScanContext
import dev.rootdetector.util.MountInfo
import dev.rootdetector.util.PackageProbe
import dev.rootdetector.util.ProcFs
import dev.rootdetector.util.ReadResult
import dev.rootdetector.util.lstat
import dev.rootdetector.util.readlinkOrNull
import java.io.File

class HookFrameworkDetector : Detector(CheckId.HOOK_FRAMEWORK) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val strongEvidence = mutableListOf<Evidence>()
        val bundledClasses = mutableListOf<Evidence>()
        val ownApk = ctx.app.applicationInfo.sourceDir

        RootCatalog.packages.filter { it.family == RootFamily.HOOK }.forEach { entry ->
            PackageProbe.find(ctx.packageManager, entry.packageName)?.let { app ->
                strongEvidence += Evidence("package", "${entry.packageName} (${entry.displayName}) ${app.versionName ?: "?"}")
            }
        }

        RootCatalog.xposedPaths.map { lstat(it) }.filter { it.exists }.take(8)
            .forEach { strongEvidence += Evidence("stat", it.describe()) }

        RootCatalog.xposedEnvVars.filter { !System.getenv(it).isNullOrEmpty() }
            .forEach { strongEvidence += Evidence("env", it) }

        RootCatalog.xposedProps.mapNotNull { name -> ctx.property(name)?.let { name to it } }
            .forEach { (name, value) -> strongEvidence += Evidence(name, value) }

        for (className in RootCatalog.hookClassProbes) {
            val clazz = runCatching { Class.forName(className, false, javaClass.classLoader) }.getOrNull()
                ?: continue
            val location = runCatching { clazz.protectionDomain?.codeSource?.location?.path }.getOrNull()
            if (location != null && ownApk != null && location == ownApk) {
                // The app bundles Xposed API stubs itself; that is not evidence of hooking.
                bundledClasses += Evidence("class (bundled in this APK)", className)
            } else {
                strongEvidence += Evidence("class", className)
            }
        }

        // A hooking framework can appear in this thread's stack if it instrumented the call path.
        Thread.currentThread().stackTrace.take(64).forEach { frame ->
            val className = frame.className
            if (RootCatalog.hookClassProbes.any { className.contains(it) }) {
                strongEvidence += Evidence("stack", className)
            }
        }

        val tokens = RootCatalog.mapTokens.getValue("hooks")
        ProcFs.readOrNull("/proc/self/maps", 2 * 1024 * 1024)?.lineSequence()
            ?.filter { line -> tokens.any { line.contains(it, ignoreCase = true) } }
            ?.take(5)
            ?.forEach { strongEvidence += Evidence("/proc/self/maps", it.trim().take(200)) }

        return when {
            strongEvidence.isNotEmpty() -> detected(
                Confidence.STRONG,
                "A hooking framework is present for this app.",
                evidence = (strongEvidence + bundledClasses).take(12),
                limitations = listOf(
                    "Hooking indicates that app behavior can be altered; it is not proof that root was granted.",
                ),
            )

            bundledClasses.isNotEmpty() -> detected(
                Confidence.WEAK,
                "Xposed API classes are bundled in the app itself; this is not evidence of hooking.",
                evidence = bundledClasses,
                limitations = listOf(
                    "Apps that ship Xposed module support include these classes without a hooking framework.",
                ),
            )

            else -> noFinding(
                Confidence.MEDIUM,
                "No Xposed/LSPosed/Riru artifacts in this process or package list.",
                limitations = listOf("Hook frameworks can hook only selected apps and hide their own artifacts."),
            )
        }
    }
}

class FridaDetector : Detector(CheckId.FRIDA) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val processEvidence = mutableListOf<Evidence>()
        val artifactEvidence = mutableListOf<Evidence>()
        // gmain/gdbus are generic GLib names; they only corroborate, never stand alone as strong.
        val weakEvidence = mutableListOf<Evidence>()
        val tokens = RootCatalog.mapTokens.getValue("frida")

        ProcFs.readOrNull("/proc/self/maps", 2 * 1024 * 1024)?.lineSequence()
            ?.filter { line -> tokens.any { line.contains(it, ignoreCase = true) } }
            ?.take(5)
            ?.forEach { processEvidence += Evidence("/proc/self/maps", it.trim().take(200)) }

        ProcFs.readOrNull("/proc/self/maps", 2 * 1024 * 1024)?.lineSequence()
            ?.filter { line ->
                val lower = line.lowercase()
                lower.contains("memfd:") && (lower.contains("frida") || lower.contains("gum") || lower.contains("agent"))
            }
            ?.take(3)
            ?.forEach { processEvidence += Evidence("memfd", it.trim().take(200)) }

        when (val sockets = ProcFs.read("/proc/net/unix", 256 * 1024)) {
            is ReadResult.Ok -> sockets.text.lineSequence()
                .drop(1)
                .mapNotNull { line ->
                    val fields = line.trim().split(Regex("\\s+"))
                    if (fields.size < 8) null else fields[7]
                }
                .filter { it.contains("frida", ignoreCase = true) }
                .take(5)
                .forEach { processEvidence += Evidence("/proc/net/unix", it.take(160)) }
            else -> Unit
        }

        val threadNames = mutableListOf<String>()
        val tasks = runCatching { File("/proc/self/task").list() }.getOrNull().orEmpty()
        tasks.take(256).forEach { tid ->
            val comm = ProcFs.readOrNull("/proc/self/task/$tid/comm", 128)?.trim()
            if (!comm.isNullOrEmpty()) {
                threadNames += comm
                if (tokens.any { comm.contains(it, ignoreCase = true) }) {
                    processEvidence += Evidence("thread $tid comm", comm.take(64))
                }
            }
        }
        val gmain = threadNames.any { it.contains("gmain", ignoreCase = true) }
        val gdbus = threadNames.any { it.contains("gdbus", ignoreCase = true) }
        val agentThread = threadNames.any { it.contains("agent-thread", ignoreCase = true) }
        val glibCount = threadNames.count {
            it.contains("gmain", ignoreCase = true) || it.contains("gdbus", ignoreCase = true)
        }
        if ((gmain && gdbus) || (gmain && agentThread) || glibCount >= 3) {
            weakEvidence += Evidence(
                "threads",
                "GLib-style thread combination (${threadNames.take(12).joinToString(",")})",
            )
        }

        runCatching { File("/proc/self/fd").list() }.getOrNull().orEmpty().take(256).forEach { fd ->
            val target = readlinkOrNull("/proc/self/fd/$fd") ?: return@forEach
            val lower = target.lowercase()
            if (lower.contains("frida") || lower.contains("linjector") ||
                (lower.contains("memfd:") && lower.contains("agent"))
            ) {
                processEvidence += Evidence("/proc/self/fd/$fd", target.take(160))
            }
        }

        RootCatalog.fridaPaths.map { lstat(it) }.filter { it.exists }.take(8)
            .forEach { artifactEvidence += Evidence("stat", it.describe()) }

        RootCatalog.fridaEnvVars.filter { !System.getenv(it).isNullOrEmpty() }
            .forEach { artifactEvidence += Evidence("env", it) }

        return when {
            processEvidence.isNotEmpty() -> detected(
                Confidence.STRONG,
                "Dynamic instrumentation is attached to this app.",
                evidence = (processEvidence + artifactEvidence + weakEvidence).take(12),
                limitations = listOf(
                    "Instrumentation is tampering evidence; it does not identify how the device was rooted.",
                ),
            )

            artifactEvidence.isNotEmpty() -> detected(
                Confidence.MEDIUM,
                "Frida artifacts or environment variables are present.",
                evidence = artifactEvidence + weakEvidence,
                limitations = listOf(
                    "A leftover frida-server binary does not prove an agent is attached to this app.",
                    "The agent can run outside this process or under a renamed library.",
                ),
            )

            weakEvidence.isNotEmpty() -> detected(
                Confidence.WEAK,
                "GLib-style thread names are present, but no Frida-specific marker corroborates them.",
                evidence = weakEvidence,
                limitations = listOf(
                    "gmain/gdbus are generic GLib thread names used by unrelated native libraries.",
                    "Treat this as context unless maps, a Gadget library, or a Frida fd also appears.",
                ),
            )

            else -> noFinding(
                Confidence.MEDIUM,
                "No Frida or Gadget markers in this process.",
                limitations = listOf("Frida can run entirely outside this app's process or use renamed libraries."),
            )
        }
    }
}

class NamespaceDiffDetector : Detector(CheckId.NAMESPACE_DIFF) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val initText = when (val result = ProcFs.read("/proc/1/mountinfo", 1024 * 1024)) {
            is ReadResult.Ok -> result.text
            ReadResult.Denied -> return unavailable(
                "PID 1's mount table is not readable, so namespaces cannot be compared.",
                limitations = listOf("This is expected on most Android releases."),
            )
            else -> return unavailable(
                "PID 1's mount table could not be read: ${ProcFs.describeFailure(result)}",
            )
        }

        val initMounts = MountInfo.parse(initText)
        val systemPoints = setOf(
            "/system", "/vendor", "/product", "/system_ext", "/odm",
            "/system_dlkm", "/vendor_dlkm",
        )

        fun key(entry: dev.rootdetector.util.MountEntry) = "${entry.mountPoint}|${entry.source}|${entry.fsType}"
        val initKeys = initMounts.filter { it.mountPoint in systemPoints }.map(::key).toSet()
        val selfOnly = ctx.mounts.filter { it.mountPoint in systemPoints && key(it) !in initKeys }

        val rootRelated = selfOnly.filter { entry ->
            val haystack = "${entry.source} ${entry.root}".lowercase()
            listOf("data/adb", "magisk", "ksu", "apatch", "kpatch").any { haystack.contains(it) }
        }

        if (rootRelated.isNotEmpty()) {
            return detected(
                Confidence.STRONG,
                "This app sees root-related mounts that PID 1 does not.",
                evidence = rootRelated.take(8).map {
                    Evidence("mountinfo", "${it.mountPoint} ← ${it.source.ifEmpty { it.fsType }}")
                },
                limitations = listOf("Per-app mount namespaces are expected; only module paths make a difference meaningful."),
            )
        }

        return noFinding(
            Confidence.MEDIUM,
            "System mounts match PID 1 (${initMounts.size} entries compared).",
            limitations = listOf(
                "If both namespaces are altered consistently, no difference will appear.",
            ),
        )
    }
}

class SelfIntegrityDetector : Detector(CheckId.SELF_INTEGRITY) {
    override suspend fun detect(ctx: ScanContext): CheckResult {
        val status = ProcFs.readOrNull("/proc/self/status", 64 * 1024)
        val tracerPid = status?.lineSequence()
            ?.firstOrNull { it.startsWith("TracerPid:") }
            ?.substringAfter(':')
            ?.trim()
            ?.toIntOrNull()
        val debuggerConnected = Debug.isDebuggerConnected()
        val debuggable = (ctx.app.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val installer = installerPackage(ctx)

        val threadTracers = mutableListOf<Evidence>()
        runCatching { File("/proc/self/task").list() }.getOrNull().orEmpty().take(128).forEach { tid ->
            val threadStatus = ProcFs.readOrNull("/proc/self/task/$tid/status", 64 * 1024) ?: return@forEach
            val threadTracer = threadStatus.lineSequence()
                .firstOrNull { it.startsWith("TracerPid:") }
                ?.substringAfter(':')
                ?.trim()
                ?.toIntOrNull()
            if (threadTracer != null && threadTracer != 0) {
                threadTracers += Evidence("task $tid TracerPid", threadTracer.toString())
            }
        }

        val evidence = buildList {
            add(Evidence("TracerPid", tracerPid?.toString() ?: "unavailable"))
            add(Evidence("Debug.isDebuggerConnected", debuggerConnected.toString()))
            add(Evidence("debuggable flag", debuggable.toString()))
            add(Evidence("installer", installer ?: "sideloaded or unknown"))
            addAll(threadTracers.take(5))
        }

        if ((tracerPid != null && tracerPid != 0) || debuggerConnected || threadTracers.isNotEmpty()) {
            return detected(
                Confidence.MEDIUM,
                "A debugger or tracer is attached to this process.",
                evidence = evidence,
                limitations = listOf("Debugging can be legitimate; treat it as tampering context, not root."),
            )
        }

        return noFinding(
            Confidence.STRONG,
            "No tracer attached; the app is not debuggable in this build.",
            evidence = evidence,
            limitations = listOf("A local self-check cannot detect a kernel that lies about its own process state."),
        )
    }

    private fun installerPackage(ctx: ScanContext): String? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            ctx.packageManager.getInstallSourceInfo(ctx.app.packageName).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            ctx.packageManager.getInstallerPackageName(ctx.app.packageName)
        }
    } catch (t: Throwable) {
        null
    }
}
