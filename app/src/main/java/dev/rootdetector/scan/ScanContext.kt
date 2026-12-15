package dev.rootdetector.scan

import android.content.Context
import android.content.pm.PackageManager
import dev.rootdetector.util.MountEntry

/** Immutable snapshot shared by every detector in one scan. */
class ScanContext(
    val app: Context,
    val allowRootProbe: Boolean,
    val properties: Map<String, String>,
    val mounts: List<MountEntry>,
) {
    val packageManager: PackageManager get() = app.packageManager

    fun property(name: String): String? = properties[name]?.takeIf { it.isNotBlank() }
}
