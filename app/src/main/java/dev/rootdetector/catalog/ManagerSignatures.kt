package dev.rootdetector.catalog

import java.security.MessageDigest

object ManagerSignatures {
    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val out = StringBuilder(digest.size * 2)
        for (byte in digest) {
            val value = byte.toInt() and 0xFF
            out.append(HEX[value ushr 4]).append(HEX[value and 0x0F])
        }
        return out.toString()
    }

    /** Matches the DER certificate exactly as the kernel does: length first, then SHA-256. */
    fun identify(
        certificateDer: ByteArray,
        keys: List<RootCatalog.ManagerKey> = RootCatalog.managerKeys,
    ): RootCatalog.ManagerKey? {
        val bySize = keys.filter { it.derSize == certificateDer.size }
        if (bySize.isEmpty()) return null
        val hash = sha256Hex(certificateDer)
        return bySize.firstOrNull { it.sha256Hex.equals(hash, ignoreCase = true) }
    }

    private val HEX = "0123456789abcdef".toCharArray()
}
