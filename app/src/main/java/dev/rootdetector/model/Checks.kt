package dev.rootdetector.model

enum class Category(val label: String) {
    DIRECT("Direct root access"),
    LEGACY("Legacy & system root"),
    MAGISK("Magisk"),
    KERNELSU("KernelSU"),
    APATCH("APatch / KernelPatch"),
    PLATFORM("Boot & platform integrity"),
    ENVIRONMENT("Emulator & runtime environment"),
    HIDING("Hiding, hooks & instrumentation"),
    REMOTE("Remote attestation"),
}

enum class CheckState(val label: String) {
    QUEUED("Queued"),
    SCANNING("Scanning"),
    NO_FINDING("No finding"),
    DETECTED("Detected"),
    INCONCLUSIVE("Inconclusive"),
    UNAVAILABLE("Unavailable"),
    ERROR("Error"),
}

enum class Confidence(val label: String) {
    DIRECT("Direct proof"),
    STRONG("Strong"),
    MEDIUM("Medium"),
    WEAK("Weak"),
    CONTEXT_ONLY("Context only"),
}

/** Stable identifiers. Order is the checklist order inside each category. */
enum class CheckId(
    val key: String,
    val category: Category,
    val title: String,
    val whatWeCheck: String,
) {
    ACTIVE_ROOT(
        "active_root",
        Category.DIRECT,
        "Root grant to this app",
        "Runs the root manager's su binary with fixed arguments and checks whether the returned identity is uid 0. Off unless you enable it.",
    ),
    SU_BINARY_PATHS(
        "su_binary_paths",
        Category.LEGACY,
        "su binaries in known locations",
        "Stats the documented su paths used by legacy root tools, recording file type, mode and errno.",
    ),
    SU_ON_PATH(
        "su_on_path",
        Category.LEGACY,
        "su on the process PATH",
        "Checks every directory of this app's inherited PATH for an su entry.",
    ),
    ROOT_MANAGER_PACKAGES(
        "root_manager_packages",
        Category.LEGACY,
        "Root manager packages",
        "Queries the exact Magisk, KernelSU, APatch, SuperSU and legacy manager package names declared in the manifest.",
    ),
    ROOT_DAEMON_SOCKETS(
        "root_daemon_sockets",
        Category.LEGACY,
        "Root daemon sockets",
        "Reads /proc/net/unix and looks for framework-specific daemon names.",
    ),
    MAGISK_MANAGER(
        "magisk_manager",
        Category.MAGISK,
        "Magisk manager app",
        "Queries the Magisk, Magisk Delta and Magisk Alpha manager package names.",
    ),
    MAGISK_FILES(
        "magisk_files",
        Category.MAGISK,
        "Magisk files and module directories",
        "Stats /data/adb/magisk and /data/adb module directories, separating missing paths from permission-denied ones.",
    ),
    MAGISK_MOUNTS(
        "magisk_mounts",
        Category.MAGISK,
        "Magisk and module mounts",
        "Parses /proc/self/mountinfo for module sources, tmpfs ramdisk mounts and system overlays.",
    ),
    ZYGISK_MAPS(
        "zygisk_maps",
        Category.MAGISK,
        "Zygisk injection in this process",
        "Scans this app's own memory map for Zygisk and Magisk libraries loaded before app code.",
    ),
    KERNELSU_MANAGER(
        "kernelsu_manager",
        Category.KERNELSU,
        "KernelSU manager app",
        "Queries the manager packages of KernelSU, KernelSU-Next, SukiSU, ReSukiSU/BakaSU, KowSU, FinaSU and MKSU.",
    ),
    KERNELSU_SIGNATURE(
        "kernelsu_signature",
        Category.KERNELSU,
        "Manager signing key",
        "Compares the certificate of each declared, visible manager package against the APK signing keys compiled into KernelSU-family kernels.",
    ),
    KSU_SUPERCALL(
        "ksu_supercall",
        Category.KERNELSU,
        "KernelSU supercall",
        "Invokes the documented reboot-syscall magic that KernelSU answers with a driver fd. Stock kernels reject it without rebooting.",
    ),
    KERNELSU_TRACES(
        "kernelsu_traces",
        Category.KERNELSU,
        "KernelSU kernel traces",
        "Reads kernel release, loaded modules and /data/adb/ksu paths for KernelSU markers.",
    ),
    APATCH_MANAGER(
        "apatch_manager",
        Category.APATCH,
        "APatch manager app",
        "Queries the APatch manager package name.",
    ),
    APATCH_TRACES(
        "apatch_traces",
        Category.APATCH,
        "APatch/KernelPatch traces",
        "Reads kernel release, loaded modules, /sys/module and /data/adb paths for APatch or KernelPatch markers.",
    ),
    VERIFIED_BOOT(
        "verified_boot",
        Category.PLATFORM,
        "Verified Boot state",
        "Reads ro.boot.verifiedbootstate, vbmeta device state, flash lock state and verity mode.",
    ),
    BUILD_SECURITY(
        "build_security",
        Category.PLATFORM,
        "Build security posture",
        "Reads Build.TAGS, Build.TYPE, ro.secure and ro.debuggable.",
    ),
    SELINUX(
        "selinux",
        Category.PLATFORM,
        "SELinux enforcement",
        "Reads /sys/fs/selinux/enforce and cross-checks getenforce.",
    ),
    PARTITION_MOUNTS(
        "partition_mounts",
        Category.PLATFORM,
        "System partition mount options",
        "Checks whether /, /system, /vendor, /product and related mounts are writable or replaced by an overlay.",
    ),
    PLATFORM_CONTEXT(
        "platform_context",
        Category.PLATFORM,
        "Platform context",
        "Records API level, release, security patch level and ABI for interpreting other results.",
    ),
    EMULATOR(
        "emulator",
        Category.ENVIRONMENT,
        "Emulator / VM environment",
        "Reads QEMU/VM properties, device nodes and vendor VM files. Context only: an emulator is not root.",
    ),
    DEVELOPER_MODE(
        "developer_mode",
        Category.ENVIRONMENT,
        "Developer options / ADB",
        "Reads development_settings_enabled, adb_enabled and adb_wifi_enabled. Context only: banks warn on developer mode, but it is not root.",
    ),
    HIDING_TOOLS(
        "hiding_tools",
        Category.HIDING,
        "App-list hiding tools",
        "Queries known app-list hiding tools (HMA-OSS, Hide My Applist, RootCloak, Hide Root). Context only: a hiding tool is not root.",
    ),
    HOOK_FRAMEWORK(
        "hook_framework",
        Category.HIDING,
        "Xposed, LSPosed, Riru frameworks",
        "Queries hook manager packages, probes framework classes in this process and scans the map for hook libraries.",
    ),
    FRIDA(
        "frida",
        Category.HIDING,
        "Frida and dynamic instrumentation",
        "Scans the map, local sockets and thread names for Frida/Gadget markers.",
    ),
    NAMESPACE_DIFF(
        "namespace_diff",
        Category.HIDING,
        "Mount namespace divergence",
        "Compares this app's system mounts with PID 1 when init's mount table is readable.",
    ),
    SELF_INTEGRITY(
        "self_integrity",
        Category.HIDING,
        "Scanner self-integrity",
        "Reads TracerPid, debugger state, debuggable flag and installer identity.",
    ),
    PLAY_INTEGRITY(
        "play_integrity",
        Category.REMOTE,
        "Play Integrity verdict",
        "Requires a backend and Play Console project; not configured in this build.",
    ),
    KEY_ATTESTATION(
        "key_attestation",
        Category.REMOTE,
        "Hardware key attestation",
        "Requires server-side certificate-chain validation; not configured in this build.",
    ),
}

data class Evidence(
    val source: String,
    val observed: String,
    val note: String? = null,
)

data class CheckResult(
    val id: CheckId,
    val state: CheckState,
    val confidence: Confidence,
    val summary: String,
    val evidence: List<Evidence> = emptyList(),
    val limitations: List<String> = emptyList(),
    val durationMs: Long = 0,
    val checkedAtMillis: Long = 0,
)
