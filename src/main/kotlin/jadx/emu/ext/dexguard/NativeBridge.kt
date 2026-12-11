package jadx.emu.ext.dexguard

import jadx.plugins.emu.api.EmuExtensionContext
import jadx.plugins.emu.exec.DvmMethodHandle
import jadx.plugins.emu.exec.NotHandled
import java.nio.file.Files
import java.util.Properties
import jadx.plugins.emu.exec.NativeBridge as EngineNativeBridge

/**
 * Record/replay bridge for native (JNI) methods.
 *
 * DexGuard's heaviest tiers push the decryption routine into a .so. There is no way to *run* that
 * code inside a pure-JVM Dalvik emulator, so this bridge lets you supply the results instead: drop a
 * `native-replay.properties` file into the extension data dir with lines of the form
 *
 *     Lcom/foo/Bar;->decrypt=1234        # int/long result
 *     Lcom/foo/Bar;->tag=release         # string result
 *
 * Two paths are covered, under every `nativeBackend` setting:
 *   - direct `native` invocation (invoke-virtual/-static straight to a native symbol) via the engine's
 *     `NativeBridge` seam (this class implements it and is passed to the VMs);
 *   - reflective `Method.invoke` of a native symbol via the Method.invoke hook ([register]).
 *
 * To run the `.so` itself, install jadx-emu-native-unidbg and set `nativeBackend=unidbg` with `nativeMethods` and
 * `nativeLibs`: it registers through the engine's native backend API and replaces this replay. See [attachUnidbgSeam].
 */
internal class NativeBridge(private val ctx: EmuExtensionContext) : EngineNativeBridge {

    private val replay = HashMap<String, String>()

    /** True when native-replay.properties supplied at least one mapping. */
    fun hasReplay(): Boolean = replay.isNotEmpty()

    /** Engine native-call seam: direct `native` invocations route here. Returns NotHandled when unlisted. */
    override fun call(className: String, methodName: String, signature: String, args: List<Any?>, receiver: Any?): Any? {
        if (replay.isEmpty()) return NotHandled
        val raw = replay["L$className;->$methodName"] ?: return NotHandled
        return coerce(raw)
    }

    fun load() {
        val f = ctx.dataDir.resolve("native-replay.properties")
        if (!Files.exists(f)) return
        runCatching {
            val p = Properties()
            Files.newInputStream(f).use { p.load(it) }
            for (name in p.stringPropertyNames()) replay[name] = p.getProperty(name)
            ctx.log.info("native replay loaded: {} entries", replay.size)
        }.onFailure { ctx.log.warn("cannot read native-replay.properties: {}", it.toString()) }
    }

    fun register(hooks: ExtHooks) {
        if (replay.isEmpty()) return
        hooks.add(HostShims.METHOD_INVOKE) { call ->
            val h = call.receiver as? DvmMethodHandle ?: return@add
            if (h.hostMethod != null) return@add
            val symbol = h.symbol ?: return@add
            // Match on the fully-qualified "Lcls;->name" key the user listed. We intentionally do not
            // gate on a native-flag check: the user populates the file precisely with the symbols they
            // want replayed (native decryptors being the usual case), and the dex method's native flag
            // is keyed by the full shortId (with return type) which a reflective symbol may not carry.
            val raw = replay[symbol.declClass + "->" + symbol.name] ?: return@add
            call.replace(coerce(raw))
        }
    }

    /**
     * Where real native execution plugs in. It is a no-op: the engine's native backend API (`NativeBackend`,
     * `NativeRequest`) is the seam, and jadx-emu-native-unidbg implements it as its own extension, opened by
     * `DexGuardExtension.resolveNativeBridge` when `nativeBackend` names it.
     */
    @Suppress("unused")
    fun attachUnidbgSeam() {
        // TODO: route reflective calls of symbol-only native handles to the backend too (they reach only the replay)
        ctx.log.debug("native execution goes through the engine's native backend API (nativeBackend), not this bridge")
    }

    private fun coerce(raw: String): Any {
        raw.toLongOrNull()?.let { l ->
            return if (l in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()) l.toInt() else l
        }
        return raw.toDoubleOrNull() ?: raw
    }
}
