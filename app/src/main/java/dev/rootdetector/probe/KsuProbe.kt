package dev.rootdetector.probe

/**
 * Minimal native probe for the KernelSU supercall.
 *
 * KernelSU installs an anon-inode driver fd when a process calls reboot(2) with
 * its magic numbers. Android apps lack CAP_SYS_BOOT, so a stock kernel rejects
 * the call before any reboot logic runs; a KernelSU kernel answers with a fd.
 */
object KsuProbe {
    private var loaded = false

    fun supercallFd(): Int? {
        return try {
            if (!loaded) {
                System.loadLibrary("ksu_probe")
                loaded = true
            }
            nativeSupercallFd()
        } catch (t: Throwable) {
            null
        }
    }

    private external fun nativeSupercallFd(): Int
}
