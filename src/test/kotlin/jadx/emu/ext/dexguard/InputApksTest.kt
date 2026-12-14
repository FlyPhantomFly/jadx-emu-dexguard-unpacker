package jadx.emu.ext.dexguard

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/** A bundle (.apks, .xapk, .apkm) stands for its apks, base first; anything else stands for itself. */
class InputApksTest {
    private fun zipBytes(vararg entries: Pair<String, ByteArray>): ByteArray {
        val o = ByteArrayOutputStream()
        ZipOutputStream(o).use { z -> for ((n, b) in entries) { z.putNextEntry(ZipEntry(n)); z.write(b); z.closeEntry() } }
        return o.toByteArray()
    }

    private fun file(ext: String, bytes: ByteArray): File = Files.createTempFile("in", ext).toFile().apply { deleteOnExit(); writeBytes(bytes) }

    private val base = zipBytes("AndroidManifest.xml" to ByteArray(4), "classes.dex" to ByteArray(8))
    private val config = zipBytes("lib/arm64-v8a/libx.so" to ByteArray(4))

    @Test fun aBundleExpandsToItsApksBaseFirst() {
        val bundle = file(".apks", zipBytes("split_config.arm64_v8a.apk" to config, "base.apk" to base, "toc.pb" to ByteArray(2)))
        val apks = InputApks.expand(listOf(bundle))
        assertEquals(listOf("base.apk", "split_config.arm64_v8a.apk"), apks.map { it.name })
        assertTrue(Repackager.isApk(apks[0]), "the base is a real apk on disk")
        assertTrue(ZipFile(apks[1]).use { it.getEntry("lib/arm64-v8a/libx.so") != null })
    }

    @Test fun anApkAndADexStandForThemselves() {
        val apk = file(".apk", base)
        val dex = file(".dex", ByteArray(8))
        assertEquals(listOf(apk, dex), InputApks.expand(listOf(apk, dex)))
    }

    @Test fun expandingTwiceReusesTheSameFiles() {
        val bundle = file(".xapk", zipBytes("base.apk" to base))
        assertEquals(InputApks.expand(listOf(bundle)), InputApks.expand(listOf(bundle)))
    }

    @Test fun theLibrariesComeFromTheSplitForTheAbi() {
        val bundle = file(".apks", zipBytes("base.apk" to base, "split_config.arm64_v8a.apk" to config, "split_config.armeabi_v7a.apk" to config))
        val apks = InputApks.expand(listOf(bundle))
        assertEquals("split_config.arm64_v8a.apk", InputApks.libraryApk(apks, "arm64-v8a")?.name)
        assertEquals("base.apk", InputApks.libraryApk(apks, "x86_64")?.name, "no split for the ABI: the base")
        val plain = file(".apk", base)
        assertEquals(plain, InputApks.libraryApk(InputApks.expand(listOf(plain)), "arm64-v8a"))
    }
}
