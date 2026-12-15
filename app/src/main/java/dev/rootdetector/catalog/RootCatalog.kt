package dev.rootdetector.catalog

enum class RootFamily(val label: String) {
    MAGISK("Magisk"),
    KERNELSU("KernelSU"),
    APATCH("APatch"),
    LEGACY("Legacy root manager"),
    HOOK("Hook framework"),
    HIDING("Root hiding tool"),
}

data class CatalogPackage(
    val packageName: String,
    val displayName: String,
    val family: RootFamily,
)

/**
 * Every package listed here must also appear in [androidManifestQueries] in the manifest,
 * otherwise Android 11+ package visibility makes the query silently return nothing.
 */
object RootCatalog {
    val packages: List<CatalogPackage> = listOf(
        CatalogPackage("com.topjohnwu.magisk", "Magisk", RootFamily.MAGISK),
        CatalogPackage("io.github.huskydg.magisk", "Magisk Delta", RootFamily.MAGISK),
        CatalogPackage("io.github.vvb2060.magisk", "Magisk Alpha", RootFamily.MAGISK),
        CatalogPackage("com.topjohnwu.magisk.debug", "Magisk debug", RootFamily.MAGISK),
        CatalogPackage("com.topjohnwu.magisk.stub", "Magisk stub", RootFamily.MAGISK),
        CatalogPackage("com.topjohnwu.magisk.installer", "Magisk installer", RootFamily.MAGISK),
        CatalogPackage("me.weishu.kernelsu", "KernelSU (also KowSU upstream default)", RootFamily.KERNELSU),
        CatalogPackage("io.github.a13e300.mksu", "MKSU", RootFamily.KERNELSU),
        CatalogPackage("com.rifsxd.ksunext", "KernelSU-Next", RootFamily.KERNELSU),
        CatalogPackage("com.sukisu.ultra", "SukiSU Ultra", RootFamily.KERNELSU),
        CatalogPackage("com.sukisu.nova", "SukiSU Nova", RootFamily.KERNELSU),
        CatalogPackage("com.resukisu.resukisu", "ReSukiSU / BakaSU", RootFamily.KERNELSU),
        CatalogPackage("me.yuki.fina", "FinaSU", RootFamily.KERNELSU),
        CatalogPackage("me.bmax.apatch", "APatch", RootFamily.APATCH),
        CatalogPackage("eu.chainfire.supersu", "SuperSU", RootFamily.LEGACY),
        CatalogPackage("com.noshufou.android.su", "Superuser", RootFamily.LEGACY),
        CatalogPackage("com.noshufou.android.su.elite", "Superuser Elite", RootFamily.LEGACY),
        CatalogPackage("com.koushikdutta.superuser", "Superuser (Koush)", RootFamily.LEGACY),
        CatalogPackage("com.thirdparty.superuser", "Superuser (third party)", RootFamily.LEGACY),
        CatalogPackage("com.yellowes.su", "SuperSU (repackaged)", RootFamily.LEGACY),
        CatalogPackage("com.kingroot.kinguser", "KingRoot", RootFamily.LEGACY),
        CatalogPackage("com.kingo.root", "KingoRoot", RootFamily.LEGACY),
        CatalogPackage("com.zhiqupk.root", "Root tool", RootFamily.LEGACY),
        CatalogPackage("org.frknkrc44.hma_oss", "HMA-OSS (Hide My Applist)", RootFamily.HIDING),
        CatalogPackage("com.tsng.hidemyapplist", "Hide My Applist", RootFamily.HIDING),
        CatalogPackage("com.devadvance.rootcloak", "RootCloak", RootFamily.HIDING),
        CatalogPackage("com.devadvance.rootcloakplus", "RootCloak Plus", RootFamily.HIDING),
        CatalogPackage("com.formyhm.hideroot", "Hide Root", RootFamily.HIDING),
        CatalogPackage("com.formyhm.hiderootPremium", "Hide Root Premium", RootFamily.HIDING),
        CatalogPackage("com.saurik.substrate", "Cydia Substrate", RootFamily.HOOK),
        CatalogPackage("de.robv.android.xposed.installer", "Xposed Installer", RootFamily.HOOK),
        CatalogPackage("org.meowcat.edxposed.manager", "EdXposed Manager", RootFamily.HOOK),
        CatalogPackage("com.solohsu.android.edxp.manager", "EdXposed Manager (Solohsu)", RootFamily.HOOK),
        CatalogPackage("io.github.lsposed.manager", "LSPosed Manager (legacy id)", RootFamily.HOOK),
        CatalogPackage("com.android.xposed.installer", "Xposed Installer (alt)", RootFamily.HOOK),
        CatalogPackage("com.xposed.installer", "Xposed Installer (legacy)", RootFamily.HOOK),
        CatalogPackage("com.mhook.MR", "MR hook manager", RootFamily.HOOK),
        CatalogPackage("org.lsposed.manager", "LSPosed Manager", RootFamily.HOOK),
    )

    val rootManagerPackages: List<CatalogPackage> = packages.filter {
        it.family == RootFamily.MAGISK || it.family == RootFamily.KERNELSU ||
            it.family == RootFamily.APATCH || it.family == RootFamily.LEGACY
    }

    // RootBeer's list plus the paths seen in banking-app detectors.
    val suPaths: List<String> = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/system/sbin/su",
        "/system/su",
        "/sbin/su",
        "/su/bin/su",
        "/system/bin/.ext/.su",
        "/system/usr/we-need-root/su-backup",
        "/system/xbin/mu",
        "/system/bin/failsafe/su",
        "/system/sd/xbin/su",
        "/vendor/bin/su",
        "/vendor/xbin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/data/adb/su",
    )

    val magiskPaths: List<String> = listOf(
        "/data/adb/magisk",
        "/data/adb/magisk/busybox",
        "/data/adb/magisk.img",
        "/data/adb/magisk.db",
        "/data/adb/magisk_simple",
        "/data/adb/system.prop",
        "/debug_ramdisk/.magisk",
        "/sbin/magisk",
        "/sbin/magiskhide",
        "/sbin/magiskpolicy",
        "/sbin/supolicy",
        "/sbin/.magisk",
        "/sbin/.core/img",
        "/sbin/.core/mirror",
        "/sbin/.core/block",
        "/system/xbin/magisk",
        "/system/bin/magisk",
        "/cache/magisk.log",
        "/data/magisk.apk",
        "/data/magisk",
        "/data/magisk.img",
        "/data/magisk.db",
        "/data/magisk_simple",
        "/data/magiskhide",
        "/data/magisk.log",
    )

    /** Shared by Magisk, KernelSU and APatch; presence is root-module evidence, not family attribution. */
    val sharedModulePaths: List<String> = listOf(
        "/data/adb/modules",
        "/data/adb/post-fs-data.d",
        "/data/adb/service.d",
    )

    val busyboxPaths: List<String> = listOf(
        "/sbin/busybox",
        "/system/xbin/busybox",
        "/system/bin/busybox",
        "/data/adb/magisk/busybox",
        "/data/adb/busybox",
    )

    val magiskEnvVars: List<String> = listOf("MAGISKTMP", "MAGISK_VER", "MAGISK_VER_CODE", "ASH_STANDALONE")

    val magiskProps: List<String> = listOf(
        "ro.magisk.version",
        "ro.magisk.versioncode",
        "ro.magisk.full.version",
        "ro.magisk.config",
        "ro.magisk.busybox",
    )

    val fridaPaths: List<String> = listOf(
        "/data/local/tmp/frida-server",
        "/data/local/tmp/frida",
        "/data/local/tmp/re.frida.server",
        "/system/bin/frida-server",
        "/system/xbin/frida-server",
        "/system/frida-server",
        "/data/app/re.frida.server",
        "/data/data/re.frida.server",
    )

    val fridaEnvVars: List<String> = listOf("FRIDA_SERVER", "FRIDA_AGENT", "FRIDA_GADGET")

    val xposedPaths: List<String> = listOf(
        "/system/bin/app_process64_xposed",
        "/system/bin/app_process32_xposed",
        "/system/bin/app_process_xposed",
        "/system/lib/libxposed_art.so",
        "/system/lib64/libxposed_art.so",
        "/system/lib/libxposed_dalvik.so",
        "/system/lib64/libxposed_dalvik.so",
        "/system/framework/XposedBridge.jar",
        "/system/priv-app/XposedInstaller/XposedInstaller.apk",
        "/data/adb/lspd",
        "/data/adb/edxp",
    )

    val xposedEnvVars: List<String> = listOf("XPRIVACY", "XPOSED_BRIDGE", "XPOSED_MODULE", "XPOSED_ENABLED")

    val xposedProps: List<String> = listOf(
        "ro.xposed.bridge",
        "ro.xposed.enabled",
        "ro.xposed.version",
        "ro.xposed.installer",
        "persist.sys.xposed.installer",
    )

    /** Emulator and VM markers. Context only: an emulator is not root. */
    val emulatorPaths: List<String> = listOf(
        "/dev/qemu_pipe",
        "/dev/goldfish_pipe",
        "/dev/nemuguest",
        "/dev/socket/qemud",
        "/dev/socket/genyd",
        "/dev/socket/baseband_genyd",
        "/data/bluestacks.prop",
        "/data/.bluestacks.prop",
        "/data/youwave_id",
        "/system/bin/microvirt-prop",
        "/system/lib/libdroid4x.so",
        "/system/lib/libnoxspeedup.so",
        "/data/property/persist.nox.simulator_version",
        "/system/etc/mumu-configs/device-prop-configs/mumu.config",
        "/boot/bstsetup.env",
    )

    val kernelSuPaths: List<String> = listOf(
        "/data/adb/ksu",
        "/data/adb/ksud",
        "/data/adb/ksu/bin/busybox",
        "/data/adb/ksu/bin/resetprop",
        "/data/adb/sukisu",
        "/data/adb/modules/ksu",
    )

    val apatchPaths: List<String> = listOf(
        "/data/adb/ap",
        "/data/adb/apd",
        "/data/adb/apatch",
        "/data/adb/ap/bin",
        "/data/adb/kpm",
    )

    /**
     * APK signing certificates accepted by KernelSU-family kernels
     * (kernel/manager/apk_sign.c, Kbuild KSU_EXPECTED_SIZE/HASH).
     * A match identifies the family key the kernel trusts even if the visible
     * package was relabelled. Only packages declared in the manifest queries are
     * examined, so a repackaged manager under an unknown ID stays invisible.
     */
    data class ManagerKey(
        val family: String,
        val derSize: Int,
        val sha256Hex: String,
    )

    val managerKeys: List<ManagerKey> = listOf(
        ManagerKey("KernelSU (official)", 0x033b, "c371061b19d8c7d7d6133c6a9bafe198fa944e50c1b31c9d8daa8d7f1fc2d2d6"),
        ManagerKey("KernelSU-Next", 0x3e6, "79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7"),
        ManagerKey("SukiSU Ultra", 0x35c, "947ae944f3de4ed4c21a7e4f7953ecf351bfa2b36239da37a34111ad29993eef"),
        ManagerKey("ReSukiSU / BakaSU", 0x377, "d3469712b6214462764a1d8d3e5cbe1d6819a0b629791b9f4101867821f1df64"),
        ManagerKey("KowSU (KOWX712)", 0x375, "484fcba6e6c43b1fb09700633bf2fb4758f13cb0b2f4457b80d075084b26c588"),
    )

    val hookClassProbes: List<String> = listOf(
        "de.robv.android.xposed.XposedBridge",
        "de.robv.android.xposed.XposedHelpers",
        "de.robv.android.xposed.IXposedHookLoadPackage",
        "org.lsposed.lspd.core.Main",
        "io.github.lsposed.lspd.core.LSPosedBridge",
        "com.elderdrivers.riru.edxp.config.EdXpConfigGlobal",
        "org.meowcat.edxposed.core.EdXposedBridge",
        "com.mhook.MR.core.MRBridge",
    )

    val mapTokens: Map<String, List<String>> = mapOf(
        "magisk" to listOf("libzygisk", "zygisk", "/debug_ramdisk/magisk", "/sbin/magisk"),
        "hooks" to listOf(
            "libriru", "liblspd", "lspatch", "edxp", "xposed", "libsubstrate",
            "sandhook", "whale", "libriru_xposed", "liblsposed", "libzygisk_lsposed",
        ),
        "frida" to listOf("frida", "gum-js", "linjector", "frida-helper", "pool-frida"),
    )

    val socketTokens: List<String> = listOf(
        "@magisk", "magisk", "@ksu", "kernelsu", "@apatch", "apatch",
        "supersu", "daemonsu", "root_daemon",
    )

    const val RULES_VERSION = "1"
}
