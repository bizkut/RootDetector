package dev.rootdetector.util

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build

data class InstalledApp(
    val packageName: String,
    val versionName: String?,
    val versionCode: Long,
)

object PackageProbe {
    fun find(packageManager: PackageManager, packageName: String): InstalledApp? = try {
        val info: PackageInfo = packageManager.getPackageInfo(packageName, 0)
        InstalledApp(
            packageName = packageName,
            versionName = info.versionName,
            versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                info.versionCode.toLong()
            },
        )
    } catch (e: PackageManager.NameNotFoundException) {
        null
    } catch (t: Throwable) {
        null
    }
}
