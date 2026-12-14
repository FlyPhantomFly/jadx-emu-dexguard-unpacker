package jadx.emu.ext.dexguard

import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.zip.ZipFile

/**
 * The apks behind the jadx inputs. A bundle (`.apks`, `.xapk`, `.apkm`) is a zip of apks with no manifest or dex of
 * its own, so everything that reads the app (candidate scan, manifest, resources, signing certificates, native
 * libraries) needs its apks: they are extracted once, base first. Any other input stands for itself.
 */
internal object InputApks {
    /** Where bundles are extracted; the extension sets its data directory, otherwise the system temp directory. */
    @Volatile var workDir: Path? = null

    private val cache = ConcurrentHashMap<String, List<File>>()

    fun expand(files: List<File>): List<File> = files.flatMap { if (isBundle(it)) apksOf(it) else listOf(it) }

    /** The apk to open the native libraries from: the split for [abi] (named with underscores, `split_config.arm64_v8a.apk`), else the first real apk. */
    fun libraryApk(apks: List<File>, abi: String): File? =
        apks.firstOrNull { it.name == "split_config.${abi.replace('-', '_')}.apk" } ?: apks.firstOrNull { Repackager.isApk(it) }

    private fun isBundle(f: File): Boolean = f.isFile && runCatching {
        ZipFile(f).use { z -> z.getEntry("AndroidManifest.xml") == null && z.getEntry("classes.dex") == null && z.entries().asSequence().any { !it.isDirectory && it.name.endsWith(".apk") } }
    }.getOrDefault(false)

    private fun apksOf(bundle: File): List<File> {
        val key = "${bundle.absolutePath}|${bundle.length()}|${bundle.lastModified()}"
        return cache.computeIfAbsent(key) {
            val id = MessageDigest.getInstance("SHA-256").digest(key.toByteArray()).take(6).joinToString("") { "%02x".format(it) }
            val dir = (workDir ?: Path.of(System.getProperty("java.io.tmpdir"))).resolve("bundle-$id").also { Files.createDirectories(it) }
            ZipFile(bundle).use { z ->
                z.entries().asSequence().filter { !it.isDirectory && it.name.endsWith(".apk") && '/' !in it.name }
                    .sortedWith(compareBy({ if (it.name == "base.apk") 0 else 1 }, { it.name }))
                    .map { e ->
                        val out = dir.resolve(e.name)
                        if (!Files.exists(out) || Files.size(out) != e.size) z.getInputStream(e).use { Files.copy(it, out, StandardCopyOption.REPLACE_EXISTING) }
                        out.toFile()
                    }.toList()
            }
        }
    }
}
