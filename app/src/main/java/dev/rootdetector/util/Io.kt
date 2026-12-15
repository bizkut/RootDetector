package dev.rootdetector.util

import java.io.ByteArrayOutputStream
import java.io.InputStream

/** Reads at most [maxBytes] and never trusts the source to be finite. */
internal fun InputStream.readLimited(maxBytes: Int): String {
    val buffer = ByteArray(8 * 1024)
    val out = ByteArrayOutputStream(minOf(maxBytes, buffer.size))
    var total = 0
    while (total < maxBytes) {
        val read = read(buffer, 0, minOf(buffer.size, maxBytes - total))
        if (read < 0) break
        out.write(buffer, 0, read)
        total += read
    }
    return out.toString(Charsets.UTF_8.name())
}
