package jadx.emu.ext.dexguard

import java.nio.file.Files
import java.nio.file.Path

/** Minimal dependency-free JSON report of a run: recovered dex files, their stats, and the fake env. */
/** What one run recovered: dexes it loaded (written or already on disk) and dexes it reached that an earlier run of the session had loaded. */
internal data class RunCounts(val loaded: Int, val written: Int, val onDisk: Int, val earlierThisSession: Int) {
    val recovered: Int get() = loaded + earlierThisSession
}

internal object RunReport {

    fun write(
        path: Path,
        dexes: List<ByteArray>,
        files: List<Path>,
        env: DeviceProfile,
        packageName: String?,
        nativeRoutine: List<NativeRoutineScan.Result> = emptyList(),
        run: RunCounts? = null,
    ) {
        val sb = StringBuilder()
        sb.append("{\n")
        sb.append("  \"package\": ").append(str(packageName)).append(",\n")
        // recoveredCount is this run's recovery when the run's counts are known, else the files in the output dir
        sb.append("  \"recoveredCount\": ").append(run?.recovered ?: dexes.size).append(",\n")
        if (run != null) {
            sb.append("  \"loadedThisRun\": ").append(run.loaded).append(",\n")
            sb.append("  \"writtenThisRun\": ").append(run.written).append(",\n")
            sb.append("  \"alreadyOnDisk\": ").append(run.onDisk).append(",\n")
            sb.append("  \"alreadyLoadedThisSession\": ").append(run.earlierThisSession).append(",\n")
            sb.append("  \"filesInOutDir\": ").append(dexes.size).append(",\n")
        }
        sb.append("  \"env\": {\n")
        sb.append("    \"minSdk\": ").append(env.minSdk).append(",\n")
        sb.append("    \"targetSdk\": ").append(env.targetSdk).append(",\n")
        sb.append("    \"sdkInt\": ").append(env.sdkInt).append(",\n")
        sb.append("    \"fingerprint\": ").append(str(env.fingerprint)).append(",\n")
        sb.append("    \"installer\": ").append(str(env.installerPackage)).append("\n")
        sb.append("  },\n")
        writeNative(sb, nativeRoutine)
        sb.append("  \"dex\": [\n")
        files.forEachIndexed { i, f ->
            val bytes = runCatching { Files.readAllBytes(f) }.getOrNull()
            sb.append("    {")
            sb.append("\"file\": ").append(str(f.fileName.toString()))
            if (bytes != null) {
                sb.append(", \"size\": ").append(bytes.size)
                sb.append(", \"classDefs\": ").append(DexBytes.classDefCount(bytes))
                sb.append(", \"sha256\": ").append(str(DexBytes.sha256(bytes)))
            }
            sb.append("}")
            sb.append(if (i == files.lastIndex) "\n" else ",\n")
        }
        sb.append("  ]\n")
        sb.append("}\n")
        Files.write(path, sb.toString().toByteArray())
    }

    /** The DexGuard "return to Java" fingerprint ([NativeRoutineScan]), so scripts can pick up the address. */
    private fun writeNative(sb: StringBuilder, results: List<NativeRoutineScan.Result>) {
        sb.append("  \"returnToJava\": {\n")
        sb.append("    \"found\": ").append(results.isNotEmpty()).append(",\n")
        sb.append("    \"libs\": [\n")
        results.forEachIndexed { i, r ->
            sb.append("      {\n")
            sb.append("        \"lib\": ").append(str(r.lib)).append(",\n")
            sb.append("        \"abi\": ").append(str(r.abi)).append(",\n")
            sb.append("        \"matches\": [\n")
            r.matches.forEachIndexed { j, m ->
                sb.append("          {")
                sb.append("\"pattern\": ").append(str(m.pattern))
                sb.append(", \"fileOffset\": ").append(m.fileOffset)
                sb.append(", \"virtualAddress\": ").append(if (m.virtualAddress >= 0) "\"0x%08x\"".format(m.virtualAddress) else null)
                sb.append(", \"register\": ").append(m.register)
                sb.append(", \"constant\": \"0x%08x\"".format(m.constant))
                sb.append("}")
                sb.append(if (j == r.matches.lastIndex) "\n" else ",\n")
            }
            sb.append("        ]\n")
            sb.append("      }")
            sb.append(if (i == results.lastIndex) "\n" else ",\n")
        }
        sb.append("    ]\n")
        sb.append("  },\n")
    }

    private fun str(s: String?): String = jsonStr(s)
}
