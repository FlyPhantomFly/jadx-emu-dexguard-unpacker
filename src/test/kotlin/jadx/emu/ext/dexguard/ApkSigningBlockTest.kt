package jadx.emu.ext.dexguard

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** The signer certificate of a v2- or v3-only APK comes from its APK Signing Block. */
class ApkSigningBlockTest {
    @TempDir lateinit var dir: File
    private val cert = javaClass.getResourceAsStream("/test-signer.der")!!.readBytes()

    private fun le32(n: Int) = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(n).array()
    private fun le64(n: Long) = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(n).array()
    private fun lp(vararg parts: ByteArray): ByteArray { val body = parts.fold(ByteArray(0)) { a, b -> a + b }; return le32(body.size) + body }

    /** A zip with one entry and an APK Signing Block holding [id] -> one signer with [cert], spliced before the central directory. */
    private fun apk(id: Int?): File {
        val zip = ByteArrayOutputStream().also { o -> ZipOutputStream(o).use { z -> z.putNextEntry(ZipEntry("AndroidManifest.xml")); z.write(1); z.closeEntry() } }.toByteArray()
        val bb = ByteBuffer.wrap(zip).order(ByteOrder.LITTLE_ENDIAN)
        val eocd = (zip.size - 22 downTo 0).first { bb.getInt(it) == 0x06054b50 }
        val cd = bb.getInt(eocd + 16)
        if (id == null) return File(dir, "plain.apk").apply { writeBytes(zip) }
        val sd = lp(ByteArray(0)) + lp(lp(cert)) + lp(ByteArray(0))   // digests, certificates, attributes
        val signer = lp(lp(*arrayOf(sd)), lp(ByteArray(0)), lp(ByteArray(0)))
        val value = lp(signer)   // the signers sequence; signer is already length-prefixed
        val pair = le64(4L + value.size) + le32(id) + value
        val size = (pair.size + 24).toLong()
        val block = le64(size) + pair + le64(size) + "APK Sig Block 42".toByteArray()
        val out = zip.copyOfRange(0, cd) + block + zip.copyOfRange(cd, zip.size)
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).putInt(eocd + block.size + 16, cd + block.size)
        return File(dir, "signed.apk").apply { writeBytes(out) }
    }

    @Test fun aV2OnlyApkGivesItsSignerCertificate() {
        val (scheme, certs) = ApkSigningBlock.certificates(apk(0x7109871a))!!
        assertEquals("v2", scheme)
        assertArrayEquals(cert, certs.single())
    }

    @Test fun aV3BlockIsReadToo() {
        val (scheme, certs) = ApkSigningBlock.certificates(apk(0xf05368c0.toInt()))!!
        assertEquals("v3", scheme)
        assertArrayEquals(cert, certs.single())
    }

    @Test fun aZipWithoutABlockHasNone() = assertNull(ApkSigningBlock.certificates(apk(null)))

    @Test fun theSplicedApkIsStillAValidZip() {
        java.util.zip.ZipFile(apk(0x7109871a)).use { assertEquals(1, it.size()) }
    }
}
