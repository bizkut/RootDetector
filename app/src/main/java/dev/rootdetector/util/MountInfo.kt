package dev.rootdetector.util

import java.util.concurrent.TimeUnit

data class MountEntry(
    val id: String,
    val parentId: String,
    val device: String,
    val root: String,
    val mountPoint: String,
    val options: String,
    val fsType: String,
    val source: String,
    val superOptions: String,
) {
    val isReadWrite: Boolean get() = options.split(',').any { it == "rw" }
    val isOverlay: Boolean get() = fsType == "overlay" || fsType == "overlayfs"
}

object MountInfo {
    fun parse(text: String, maxEntries: Int = 4096): List<MountEntry> {
        val entries = ArrayList<MountEntry>(256)
        for (line in text.lineSequence()) {
            if (entries.size >= maxEntries) break
            if (line.isBlank()) continue
            val fields = line.split(' ')
            if (fields.size < 10) continue
            val separator = fields.indexOfFirst { it == "-" }
            if (separator < 0 || separator + 2 >= fields.size) continue
            entries += MountEntry(
                id = fields[0],
                parentId = fields[1],
                device = fields[2],
                root = unescape(fields[3]),
                mountPoint = unescape(fields[4]),
                options = fields[5],
                fsType = fields[separator + 1],
                source = unescape(fields[separator + 2]),
                superOptions = fields.getOrElse(separator + 3) { "" },
            )
        }
        return entries
    }

    /** mountinfo encodes space, tab, newline and backslash as three-digit octal escapes. */
    fun unescape(value: String): String {
        if (!value.contains('\\')) return value
        val out = StringBuilder(value.length)
        var index = 0
        while (index < value.length) {
            val char = value[index]
            if (char == '\\' && index + 3 < value.length) {
                val a = value[index + 1]
                val b = value[index + 2]
                val c = value[index + 3]
                if (a in '0'..'7' && b in '0'..'7' && c in '0'..'7') {
                    out.append(((a - '0') * 64 + (b - '0') * 8 + (c - '0')).toChar())
                    index += 4
                    continue
                }
            }
            out.append(char)
            index++
        }
        return out.toString()
    }

    fun propertyLines(text: String): Map<String, String> {
        val values = LinkedHashMap<String, String>()
        for (line in text.lineSequence()) {
            if (line.length < 6 || line[0] != '[') continue
            val keyEnd = line.indexOf(']')
            if (keyEnd <= 1) continue
            val colon = line.indexOf(':', keyEnd)
            if (colon < 0) continue
            val valueStart = line.indexOf('[', colon)
            if (valueStart < 0) continue
            val valueEnd = line.indexOf(']', valueStart)
            if (valueEnd < 0) continue
            values[line.substring(1, keyEnd)] = line.substring(valueStart + 1, valueEnd)
        }
        return values
    }

    fun readBootProperties(timeoutSeconds: Long = 3): Map<String, String> = try {
        val process = ProcessBuilder("/system/bin/getprop")
            .redirectErrorStream(true)
            .start()
        val text = process.inputStream.use { it.readLimited(256 * 1024) }
        if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) process.destroyForcibly()
        propertyLines(text)
    } catch (t: Throwable) {
        emptyMap()
    }
}
