package dev.rootdetector.util

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants

data class FileStat(
    val path: String,
    val exists: Boolean,
    val errno: Int? = null,
    val mode: Int = 0,
    val size: Long = 0,
    val uid: Int = -1,
) {
    val isExecutable: Boolean get() = exists && (mode and OsConstants.S_IXUSR) != 0
    val isSymlink: Boolean get() = exists && (mode and OsConstants.S_IFMT) == OsConstants.S_IFLNK
    val isRegular: Boolean get() = exists && (mode and OsConstants.S_IFMT) == OsConstants.S_IFREG
    val isDirectory: Boolean get() = exists && (mode and OsConstants.S_IFMT) == OsConstants.S_IFDIR

    fun errnoName(): String = when (errno) {
        null -> "-"
        OsConstants.ENOENT -> "ENOENT"
        OsConstants.ENOTDIR -> "ENOTDIR"
        OsConstants.EACCES -> "EACCES"
        OsConstants.EPERM -> "EPERM"
        else -> "errno $errno"
    }

    fun describe(): String {
        if (!exists) return "$path — ${errnoName()}"
        val type = when {
            isSymlink -> "symlink"
            isRegular -> "file"
            isDirectory -> "dir"
            else -> "mode 0${Integer.toOctalString(mode)}"
        }
        return "$path — $type, mode 0${Integer.toOctalString(mode and 0x1FF)}, uid $uid, ${size}B"
    }
}

fun readlinkOrNull(path: String): String? = try {
    Os.readlink(path)
} catch (t: Throwable) {
    null
}

/**
 * A symlink carries mode 0777, so a dangling link named `su` would otherwise look
 * executable. Resolve one level and require the target to exist.
 */
fun executableTargetExists(path: String): Boolean {
    val stat = lstat(path)
    if (!stat.exists) return false
    if (!stat.isSymlink) return stat.isExecutable
    val target = readlinkOrNull(path) ?: return false
    val resolved = if (target.startsWith("/")) {
        target
    } else {
        val parent = path.substringBeforeLast('/', "")
        if (parent.isEmpty()) "/$target" else "$parent/$target"
    }
    val targetStat = lstat(resolved)
    return targetStat.exists && (targetStat.isExecutable || targetStat.isSymlink)
}

fun lstat(path: String): FileStat = try {
    val stat = Os.lstat(path)
    FileStat(path, exists = true, mode = stat.st_mode, size = stat.st_size, uid = stat.st_uid.toInt())
} catch (e: ErrnoException) {
    FileStat(path, exists = false, errno = e.errno)
} catch (t: Throwable) {
    FileStat(path, exists = false)
}
