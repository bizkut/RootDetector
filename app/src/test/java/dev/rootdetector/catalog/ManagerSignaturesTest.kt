package dev.rootdetector.catalog

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ManagerSignaturesTest {
    @Test
    fun identifiesCertificateByExactLengthAndDigest() {
        val certificate = ByteArray(96) { it.toByte() }
        val key = RootCatalog.ManagerKey("Test family", certificate.size, ManagerSignatures.sha256Hex(certificate))

        assertEquals(key, ManagerSignatures.identify(certificate, listOf(key)))
    }

    @Test
    fun rejectsSameLengthWithDifferentContent() {
        val certificate = ByteArray(96) { it.toByte() }
        val key = RootCatalog.ManagerKey("Test family", certificate.size, ManagerSignatures.sha256Hex(ByteArray(96)))

        assertNull(ManagerSignatures.identify(certificate, listOf(key)))
    }

    @Test
    fun rejectsDifferentLengthBeforeHashing() {
        val certificate = ByteArray(96)
        val key = RootCatalog.ManagerKey("Test family", 95, ManagerSignatures.sha256Hex(certificate))

        assertNull(ManagerSignatures.identify(certificate, listOf(key)))
    }

    @Test
    fun sha256IsLowercaseHex() {
        val hash = ManagerSignatures.sha256Hex("abc".toByteArray())

        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hash)
    }

    @Test
    fun kernelSuFamilyKeysAreFullLengthDigests() {
        val size = RootCatalog.managerKeys.size
        assertEquals(5, size)
        RootCatalog.managerKeys.forEach { key ->
            assertEquals(64, key.sha256Hex.length)
            assertEquals(key.sha256Hex.lowercase(), key.sha256Hex)
            assertEquals(0, key.derSize % 1)
        }
    }
}
