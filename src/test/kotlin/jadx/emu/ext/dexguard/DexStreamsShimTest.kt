package jadx.emu.ext.dexguard

import jadx.plugins.emu.api.Hooks
import jadx.plugins.emu.exec.EngineContext
import jadx.plugins.emu.exec.ExecLimits
import jadx.plugins.emu.exec.HostBoundary
import jadx.plugins.emu.exec.Vm
import jadx.plugins.emu.exec.runtime.DvmObject
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

/**
 * The host side of an emulated InputStream ([DexStreams.DexInputStream]): the JDK zip chain reads the
 * loader's emulated filter streams through it, so it must pass the emulated read's end of stream
 * through unchanged, turn an Unknown or a throw into an IOException without starting the stream
 * over, and let a ZipInputStream reach its end.
 */
class DexStreamsShimTest {
    private val limits = ExecLimits(maxSteps = 200_000, maxMillis = 5_000, maxDepth = 32)

    private val source = EmuTestDex.assemble(
        // Pass-through filter: both reads delegate to `in`, as a FilterInputStream subclass does.
        EmuTestDex.cls("LS;", """
            .method public constructor <init>(Ljava/io/InputStream;)V
                .registers 2
                invoke-direct {p0, p1}, Ljava/io/FilterInputStream;-><init>(Ljava/io/InputStream;)V
                return-void
            .end method
            .method public read()I
                .registers 2
                iget-object v0, p0, Ljava/io/FilterInputStream;->in:Ljava/io/InputStream;
                invoke-virtual {v0}, Ljava/io/InputStream;->read()I
                move-result v0
                return v0
            .end method
            .method public read([BII)I
                .registers 5
                iget-object v0, p0, Ljava/io/FilterInputStream;->in:Ljava/io/InputStream;
                invoke-virtual {v0, p1, p2, p3}, Ljava/io/InputStream;->read([BII)I
                move-result v0
                return v0
            .end method
        """, superType = "Ljava/io/FilterInputStream;"),
        // Throwing filter: counts its reads, then throws IOException.
        EmuTestDex.cls("LT;", """
            .field public static calls:I
            .method public constructor <init>(Ljava/io/InputStream;)V
                .registers 2
                invoke-direct {p0, p1}, Ljava/io/FilterInputStream;-><init>(Ljava/io/InputStream;)V
                return-void
            .end method
            .method public read([BII)I
                .registers 6
                sget v0, LT;->calls:I
                add-int/lit8 v0, v0, 1
                sput v0, LT;->calls:I
                new-instance v0, Ljava/io/IOException;
                const-string v1, "unexpected block size"
                invoke-direct {v0, v1}, Ljava/io/IOException;-><init>(Ljava/lang/String;)V
                throw v0
            .end method
        """, superType = "Ljava/io/FilterInputStream;"),
        // Unknown filter: the read's result comes from a class the source does not have.
        EmuTestDex.cls("LU;", """
            .method public constructor <init>(Ljava/io/InputStream;)V
                .registers 2
                invoke-direct {p0, p1}, Ljava/io/FilterInputStream;-><init>(Ljava/io/InputStream;)V
                return-void
            .end method
            .method public read([BII)I
                .registers 5
                invoke-static {}, Lcom/absent/Nope;->x()I
                move-result v0
                return v0
            .end method
        """, superType = "Ljava/io/FilterInputStream;"),
        EmuTestDex.cls("LF;", """
            .method public static make(ILjava/io/InputStream;)Ljava/io/InputStream;
                .registers 3
                if-nez p0, :t
                new-instance v0, LS;
                invoke-direct {v0, p1}, LS;-><init>(Ljava/io/InputStream;)V
                return-object v0
                :t
                const/4 v1, 1
                if-ne p0, v1, :u
                new-instance v0, LT;
                invoke-direct {v0, p1}, LT;-><init>(Ljava/io/InputStream;)V
                return-object v0
                :u
                new-instance v0, LU;
                invoke-direct {v0, p1}, LU;-><init>(Ljava/io/InputStream;)V
                return-object v0
            .end method
        """),
    )

    private val hooks = ExtHooks(Hooks())
    private val vm: Vm = EngineContext(source, limits, HostBoundary(), hooks.raw).newVm(limits, androidEnvUnknown = false)
    private val streams = DexStreams(source) { vm }.also { it.register(hooks) }

    private fun emulated(kind: Int, inner: ByteArrayInputStream): DexStreams.DexInputStream {
        val obj = vm.invoke(EmuTestDex.method(source, "LF;", "make(ILjava/io/InputStream;)Ljava/io/InputStream;"), listOf(kind, inner))
        return streams.DexInputStream(assertInstanceOfDvm(obj))
    }

    private fun assertInstanceOfDvm(v: Any?): DvmObject {
        assertNotNull(v)
        return v as? DvmObject ?: throw AssertionError("not an emulated object: $v (${v?.javaClass})")
    }

    @Test
    fun singleByteReadsReturnTheBytesThenStayAtEndOfStream() {
        val s = emulated(0, ByteArrayInputStream(byteArrayOf(7, 8, 9)))
        assertEquals(listOf(7, 8, 9), List(3) { s.read() })
        assertEquals(-1, s.read())
        assertEquals(-1, s.read())
    }

    @Test
    fun bulkReadsReturnTheBytesAtTheOffsetThenStayAtEndOfStream() {
        val s = emulated(0, ByteArrayInputStream(byteArrayOf(1, 2, 3, 4, 5)))
        val b = ByteArray(8)
        assertEquals(5, s.read(b, 2, 6))
        assertArrayEquals(byteArrayOf(0, 0, 1, 2, 3, 4, 5, 0), b)
        assertEquals(-1, s.read(b, 0, 8))
        assertEquals(-1, s.read(b, 0, 8))
    }

    @Test
    fun aThrowingReadEndsWithIOExceptionAndNeverReadsTheInnerStreamFromTheStart() {
        val inner = ByteArrayInputStream(byteArrayOf(1, 2, 3))
        val s = emulated(1, inner)
        assertThrows(IOException::class.java) { s.read(ByteArray(4), 0, 4) }
        assertThrows(IOException::class.java) { s.read(ByteArray(4), 0, 4) }
        // The host never bypasses the emulated filter to the raw inner bytes.
        assertEquals(3, inner.available())
    }

    @Test
    fun anUnknownReadEndsWithIOExceptionAndNeverReadsTheInnerStreamFromTheStart() {
        val inner = ByteArrayInputStream(byteArrayOf(1, 2, 3))
        val s = emulated(2, inner)
        assertThrows(IOException::class.java) { s.read(ByteArray(4), 0, 4) }
        assertThrows(IOException::class.java) { s.read(ByteArray(4), 0, 4) }
        assertEquals(3, inner.available())
    }

    @Test
    fun aZipInputStreamOverTheShimYieldsTheEntryThenNull() {
        val payload = ByteArray(3000) { (it * 31).toByte() }
        val zip = ByteArrayOutputStream().also { bos ->
            ZipOutputStream(bos).use { z -> z.putNextEntry(ZipEntry("classes.dex")); z.write(payload); z.closeEntry() }
        }.toByteArray()
        val zis = ZipInputStream(emulated(0, ByteArrayInputStream(zip)))
        val e = zis.nextEntry
        assertEquals("classes.dex", e?.name)
        assertArrayEquals(payload, zis.readBytes())
        assertNull(zis.nextEntry)
        assertNull(zis.nextEntry)
    }
}
