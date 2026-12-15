package dev.rootdetector.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MountInfoTest {
    @Test
    fun parsesEscapedMountPoint() {
        val text = "42 1 253:4 / /data/media\\040dir rw,relatime shared:1 - ext4 /dev/block/sda1 rw,seclabel\n"
        val entries = MountInfo.parse(text)

        assertEquals(1, entries.size)
        assertEquals("/data/media dir", entries.single().mountPoint)
        assertTrue(entries.single().isReadWrite)
        assertEquals("ext4", entries.single().fsType)
    }

    @Test
    fun skipsLinesThatAreNotMountInfo() {
        val text = "\n" +
            "42 1 253:4 / /system ro - ext4\n" +
            "this is not mountinfo\n" +
            "1 0 0:1 / /system ro shared:1 - overlay none ro\n"

        val entries = MountInfo.parse(text)

        assertEquals(1, entries.size)
        assertEquals("overlay", entries.single().fsType)
        assertTrue(entries.single().isOverlay)
        assertFalse(entries.single().isReadWrite)
    }

    @Test
    fun capsEntryCount() {
        val line = "1 0 0:1 / /system ro shared:1 - ext4 /dev/block/sda1 ro\n"
        val entries = MountInfo.parse(line.repeat(10), maxEntries = 4)
        assertEquals(4, entries.size)
    }

    @Test
    fun decodesOctalEscapes() {
        assertEquals("a\tb", MountInfo.unescape("a\\011b"))
        assertEquals("a\\b", MountInfo.unescape("a\\134b"))
        assertEquals("plain", MountInfo.unescape("plain"))
        assertEquals("\\04", MountInfo.unescape("\\04"))
    }

    @Test
    fun parsesGetpropOutput() {
        val values = MountInfo.propertyLines(
            "[ro.secure]: [1]\n" +
                "[ro.boot.verifiedbootstate]: [green]\n" +
                "[malformed line\n" +
                "[empty]: []\n",
        )

        assertEquals("1", values["ro.secure"])
        assertEquals("green", values["ro.boot.verifiedbootstate"])
        assertEquals("", values["empty"])
        assertEquals(3, values.size)
    }
}
