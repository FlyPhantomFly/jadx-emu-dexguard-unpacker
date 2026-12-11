package jadx.emu.ext.dexguard

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Reads the signer certificates of an APK's v2/v3 signature scheme from its APK Signing Block, the block that sits
 * right before the zip central directory. An APK signed only with v2 or v3 has no META-INF certificate.
 */
internal object ApkSigningBlock {
    private const val EOCD_MAGIC = 0x06054b50
    private const val V2 = 0x7109871a
    private const val V3 = 0xf05368c0.toInt()
    private const val V31 = 0x1b93ad61
    private val MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)

    /** The scheme name and the first signer's certificates (DER), in ART's preference order v3.1, v3, v2; null if there is no block. */
    fun certificates(apk: File): Pair<String, List<ByteArray>>? = RandomAccessFile(apk, "r").use { f ->
        val cdOffset = centralDirectoryOffset(f) ?: return null
        if (cdOffset < 32) return null
        val footer = ByteArray(24); f.seek(cdOffset - 24); f.readFully(footer)
        if (!footer.copyOfRange(8, 24).contentEquals(MAGIC)) return null
        val size = ByteBuffer.wrap(footer, 0, 8).order(ByteOrder.LITTLE_ENDIAN).long
        val start = cdOffset - size - 8
        if (size < 24 || size > Int.MAX_VALUE || start < 0) return null
        val block = ByteArray(size.toInt() - 24); f.seek(start + 8); f.readFully(block)
        val pairs = HashMap<Int, ByteBuffer>()
        val b = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
        while (b.remaining() >= 12) {
            val len = b.long
            if (len < 4 || len > b.remaining()) return null
            val id = b.int
            val value = b.slice().order(ByteOrder.LITTLE_ENDIAN).limit((len - 4).toInt()) as ByteBuffer
            pairs.putIfAbsent(id, value)
            b.position(b.position() + (len - 4).toInt())
        }
        for ((id, name) in listOf(V31 to "v3.1", V3 to "v3", V2 to "v2")) {
            val v = pairs[id] ?: continue
            val certs = runCatching { firstSignerCerts(v.duplicate().order(ByteOrder.LITTLE_ENDIAN)) }.getOrNull()
            if (!certs.isNullOrEmpty()) return name to certs
        }
        null
    }

    // signers: lp-sequence of lp-signer; signer: lp-signedData, ...; signedData: lp-digests, lp-certificates, ...
    private fun firstSignerCerts(v: ByteBuffer): List<ByteArray> {
        val signers = lp(v)
        val signer = lp(signers)
        val signedData = lp(signer)
        lp(signedData)                       // digests
        val certs = lp(signedData)
        val out = ArrayList<ByteArray>()
        while (certs.hasRemaining()) { val c = lp(certs); out.add(ByteArray(c.remaining()).also { c.get(it) }) }
        return out
    }

    private fun lp(b: ByteBuffer): ByteBuffer {
        val n = b.int
        require(n >= 0 && n <= b.remaining()) { "bad length $n" }
        val s = b.slice().order(ByteOrder.LITTLE_ENDIAN).limit(n) as ByteBuffer
        b.position(b.position() + n)
        return s
    }

    private fun centralDirectoryOffset(f: RandomAccessFile): Long? {
        val len = f.length()
        val scan = minOf(len, 65_535L + 22).toInt()
        val tail = ByteArray(scan); f.seek(len - scan); f.readFully(tail)
        val t = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
        for (i in scan - 22 downTo 0) {
            if (t.getInt(i) == EOCD_MAGIC && t.getShort(i + 20).toInt() and 0xffff == scan - 22 - i) {
                return t.getInt(i + 16).toLong() and 0xffffffffL
            }
        }
        return null
    }
}
