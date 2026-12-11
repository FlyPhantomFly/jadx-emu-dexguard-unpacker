package jadx.emu.ext.dexguard

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

/** The scanner ranks loader-like classes from the raw dex, and by method signatures when no dex can be parsed. */
class CandidateScannerTest {
    @TempDir lateinit var dir: File

    private val classes = arrayOf(
        EmuTestDex.cls("Lx/Ldr;", """
            .method public loadClass(Ljava/lang/String;)Ljava/lang/Class;
                .registers 2
                const/4 v0, 0
                return-object v0
            .end method
        """, superType = "Ljava/lang/ClassLoader;"),
        EmuTestDex.cls("Lx/Plain;", EmuTestDex.staticMethod("f()V", 0, "return-void")),
    )
    private val source = EmuTestDex.assemble(*classes)

    @Test fun anUnparseableDexFallsBackToTheSignaturePass() {
        val bad = File(dir, "classes.dex").apply { writeBytes("dex\n035\u0000".toByteArray() + ByteArray(8)) }
        val hits = CandidateScanner(listOf(bad), source).scan()
        assertEquals("Lx/Ldr;", hits.firstOrNull()?.cls, hits.toString())
    }

    @Test fun theRawDexRanksTheLoader() {
        val hits = CandidateScanner(listOf(EmuTestDex.assembleFile(*classes)), source).scan()
        assertEquals("Lx/Ldr;", hits.firstOrNull()?.cls, hits.toString())
        assertTrue(hits.none { it.cls == "Lx/Plain;" }, hits.toString())
    }
}
