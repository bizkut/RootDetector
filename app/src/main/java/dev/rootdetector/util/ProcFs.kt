package dev.rootdetector.util

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.FileInputStream

sealed interface ReadResult {
    data class Ok(val text: String) : ReadResult
    data object Missing : ReadResult
    data object Denied : ReadResult
    data class Failed(val reason: String) : ReadResult
}

object ProcFs {
    /** Opens the path without following symlinks and reads a bounded prefix. */
    fun read(path: String, maxBytes: Int = 512 * 1024): ReadResult = try {
        val fd = Os.open(path, OsConstants.O_RDONLY or OsConstants.O_CLOEXEC, 0)
        FileInputStream(fd).use { stream ->
            ReadResult.Ok(stream.readLimited(maxBytes))
        }
    } catch (e: ErrnoException) {
        when (e.errno) {
            OsConstants.ENOENT, OsConstants.ENOTDIR -> ReadResult.Missing
            OsConstants.EACCES, OsConstants.EPERM -> ReadResult.Denied
            else -> ReadResult.Failed("errno ${e.errno}")
        }
    } catch (t: Throwable) {
        ReadResult.Failed(t.javaClass.simpleName)
    }

    fun readOrNull(path: String, maxBytes: Int = 512 * 1024): String? =
        (read(path, maxBytes) as? ReadResult.Ok)?.text

    fun describeFailure(result: ReadResult): String = when (result) {
        is ReadResult.Ok -> "readable"
        ReadResult.Missing -> "missing (ENOENT)"
        ReadResult.Denied -> "permission denied (EACCES)"
        is ReadResult.Failed -> "unreadable (${result.reason})"
    }
}
