package jadx.emu.ext.dexguard

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class DexBytesAndVfsTest {
    private fun header(version: String, fileSize: Int, containerSize: Int, total: Int): ByteArray {
        val b = ByteArray(total)
        "dex\n$version\u0000".toByteArray(Charsets.US_ASCII).copyInto(b)
        val bb = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN)
        bb.putInt(0x20, fileSize); bb.putInt(0x24, 0x78)   // file_size, header_size (v41 header is 0x78 bytes)
        bb.putInt(0x70, containerSize)                      // container_size
        bb.putInt(0x74, 0)                                  // header_offset of the first dex
        return b
    }

    @Test fun aV41ContainerIsNotRewrittenWithContainerValues() {
        // the first dex of a 0x200-byte container is 0x100 bytes; its header must keep file_size 0x100
        val c = header("041", 0x100, 0x200, 0x200)
        val r = DexBytes.repair(c)
        assertEquals(0x100, ByteBuffer.wrap(r).order(ByteOrder.LITTLE_ENDIAN).getInt(0x20))
        assertArrayEquals(c, r)
    }

    @Test fun aReadByBasenameNeedsAUniqueMatch() {
        val vfs = VirtualFs()
        vfs.put("/data/user/0/app/files/a/payload.dex", byteArrayOf(1))
        assertArrayEquals(byteArrayOf(1), vfs.read("/somewhere/else/payload.dex"))
        vfs.put("/data/user/0/app/cache/payload.dex", byteArrayOf(2))
        assertNull(vfs.read("/somewhere/else/payload.dex"))
        assertArrayEquals(byteArrayOf(2), vfs.read("/data/user/0/app/cache/payload.dex"))
    }
}
