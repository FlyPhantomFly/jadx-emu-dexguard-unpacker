package jadx.emu.ext.dexguard

import jadx.plugins.emu.exec.DvmClass
import jadx.plugins.emu.exec.DvmField
import jadx.plugins.emu.exec.DvmMethodHandle
import jadx.plugins.emu.exec.NotHandled
import jadx.plugins.emu.exec.DvmCtorHandle
import jadx.plugins.emu.exec.runtime.DvmObject
import java.io.ByteArrayInputStream

internal class HostShims(private val app: AppInfo, private val profile: DeviceProfile = DeviceProfile()) {

    fun register(hooks: ExtHooks) {
        registerFrameworkMembers(hooks)
        registerArchiveAccess(hooks)
        registerRaspEnv(hooks)
        hooks.registerMethod("Ljava/lang/System;", "identityHashCode") { _, a -> System.identityHashCode(a.getOrNull(0)) }
        // The loader sizes its buffers from the runtime's memory report. The engine denies
        // Runtime.getRuntime (emu-unsafe), so freeMemory/maxMemory arrive on an Unknown receiver
        // and then answer Unknown; the resulting Unknown buffer poisons the stream (10.1.320's
        // kkSS path). The values are analysis constants, not device state.
        hooks.registerMethod("Ljava/lang/Runtime;", "freeMemory") { _, _ -> profile.freeMemoryBytes }
        hooks.registerMethod("Ljava/lang/Runtime;", "maxMemory") { _, _ -> profile.maxMemoryBytes }
        hooks.registerMethod("Ljava/lang/Runtime;", "totalMemory") { _, _ -> profile.totalMemoryBytes }
        hooks.registerMethod("Ljava/lang/Runtime;", "availableProcessors") { _, _ -> profile.availableProcessors }
        hooks.add("Ljava/lang/System;->getProperty") { call ->
            SYSTEM_PROPERTIES[call.args.getOrNull(0)]?.let { call.replace(it.replace("{pkg}", app.packageName ?: "app")) }
        }
    }

    /** Timing + anti-tamper surface: a monotonic wall clock, no debugger, a consistent Build, ANDROID_ID. */
    private fun registerRaspEnv(hooks: ExtHooks) {
        // name-only: the symbol-only handles carry Object as the return type, so an
        // exact-signature key never matches through the reflective dismantle's hook consult
        hooks.add("Ljava/lang/System;->currentTimeMillis") { call -> call.replace(VirtualClock.currentTimeMillis()) }
        hooks.add("Ljava/lang/System;->nanoTime") { call -> call.replace(VirtualClock.nanoTime()) }

        for (cls in listOf("Landroid/os/Debug;")) {
            hooks.registerMethod(cls, "isDebuggerConnected") { _, _ -> false }
            hooks.registerMethod(cls, "waitingForDebugger") { _, _ -> false }
        }
        hooks.registerMethod("Landroid/app/ActivityManager;", "isUserAMonkey") { _, _ -> false }
        hooks.registerMethod("Landroid/os/Debug;", "threadCpuTimeNanos") { _, _ -> VirtualClock.nanoTime() }

        // A deterministic Random: the host policy denies java.util.Random (emu-unsafe) and an
        // Unknown in its place feeds the anti-tamper arithmetic. Name-only keys (the
        // Object-return placeholder); the ctor covers both the direct instruction and a
        // Method.invoke of the handle (the engine's consult passes (target, varargs)).
        hooks.add("Ljava/util/Random;-><init>") { call ->
            (call.args.getOrNull(0) as? Long)?.let { VirtualRandom.seed(it) }
            call.replace(DvmObject("Ljava/util/Random;"))
        }
        hooks.add("Ljava/lang/reflect/Constructor;->newInstance([Ljava/lang/Object;)Ljava/lang/Object;") { call ->
            val h = call.receiver as? DvmCtorHandle ?: return@add
            if (h.owner != "Ljava/util/Random;") return@add
            val inner = (call.args.getOrNull(0) as? Array<*>)?.toList()
                ?: ((call.args.getOrNull(1) as? Array<*>)?.toList() ?: emptyList())
            (inner.getOrNull(0) as? Long)?.let { VirtualRandom.seed(it) }
            call.replace(DvmObject("Ljava/util/Random;"))
        }
        hooks.registerMethod("Ljava/util/Random;", "nextInt") { _, a ->
            (a.getOrNull(0) as? Int)?.let { VirtualRandom.nextInt(it) } ?: VirtualRandom.nextInt()
        }
        hooks.registerMethod("Ljava/util/Random;", "nextLong") { _, _ -> VirtualRandom.nextLong() }
        hooks.registerMethod("Ljava/util/Random;", "nextBoolean") { _, _ -> VirtualRandom.nextBoolean() }
        hooks.registerMethod("Ljava/util/Random;", "nextFloat") { _, _ -> VirtualRandom.nextFloat() }
        hooks.registerMethod("Ljava/util/Random;", "nextDouble") { _, _ -> VirtualRandom.nextDouble() }
        hooks.registerMethod("Ljava/util/Random;", "nextBytes") { _, a ->
            (a.getOrNull(0) as? ByteArray)?.let { VirtualRandom.nextBytes(it) }; null
        }
        hooks.registerMethod("Ljava/util/Random;", "setSeed") { _, _ -> null }

        // The emulated objects' chain-bottom: a super() call to Object.<init> on a DvmObject
        // receiver cannot be served by the host dispatch (the receiver is not a host object)
        // and is a no-op semantically.
        hooks.add("Ljava/lang/Object;-><init>") { call -> call.replace(null) }

        // Stream close on an emulated wrapper: no host state to release.
        hooks.add("Ljava/io/FilterInputStream;->close") { call -> call.replace(null) }

        // ThreadLocal on the single emulated thread: a null-backed stub (the app checks).
        hooks.add("Ljava/lang/ThreadLocal;-><init>") { call ->
            call.replace(DvmObject("Ljava/lang/ThreadLocal;").apply { fields["Ljava/lang/ThreadLocal;.value"] = null })
        }
        hooks.registerMethod("Ljava/lang/ThreadLocal;", "get") { recv, _ ->
            (recv as? DvmObject)?.fields?.get("Ljava/lang/ThreadLocal;.value")
        }
        hooks.registerMethod("Ljava/lang/ThreadLocal;", "set") { recv, a ->
            (recv as? DvmObject)?.fields?.set("Ljava/lang/ThreadLocal;.value", a.getOrNull(0)); null
        }

        // Settings.Secure.getString(cr, "android_id") and friends
        for (cls in listOf("Landroid/provider/Settings\$Secure;", "Landroid/provider/Settings\$System;", "Landroid/provider/Settings\$Global;")) {
            hooks.registerMethod(cls, "getString") { _, a ->
                when (a.getOrNull(1) as? String) { "android_id" -> profile.androidId; else -> null }
            }
        }

        // Build.* read reflectively (Build.class.getDeclaredField("MODEL").get(null)). Direct sget-object
        // of Build fields goes through jadx-emu's own framework model, not this hook.
        for (getter in FIELD_GETTERS) {
            hooks.add("Ljava/lang/reflect/Field;->$getter") { call ->
                val f = call.receiver as? DvmField ?: return@add
                buildFieldValue(f.ref.declClass, f.ref.name)?.let { call.replace(it) }
            }
        }
    }

    internal fun buildFieldValue(declClass: String, name: String): Any? = when (declClass) {
        "Landroid/os/Build;" -> when (name) {
            "MODEL" -> profile.model; "MANUFACTURER" -> profile.manufacturer; "BRAND" -> profile.brand
            "DEVICE" -> profile.device; "PRODUCT" -> profile.product; "HARDWARE" -> profile.hardware
            "FINGERPRINT" -> profile.fingerprint; "TAGS" -> profile.tags; "TYPE" -> profile.type
            else -> null
        }
        "Landroid/os/Build\$VERSION;" -> when (name) {
            "SDK_INT" -> profile.sdkInt
            "RELEASE" -> when (profile.sdkInt) { 34 -> "14"; 33 -> "13"; 32 -> "12"; 31 -> "12"; 30 -> "11"; 29 -> "10"; 28 -> "9"; 27 -> "8.1"; 26 -> "8.0"; else -> profile.sdkInt.toString() }
            else -> null
        }
        else -> null
    }

    private fun registerFrameworkMembers(hooks: ExtHooks) {
        for (getter in FIELD_GETTERS) {
            hooks.add("Ljava/lang/reflect/Field;->$getter") { call ->
                val f = call.receiver as? DvmField ?: return@add
                if (!hooks.isFrameworkClass(f.ref.declClass)) return@add
                val v = call.vm.hooks.env.field(f.ref.declClass, f.ref.name)
                if (v !== NotHandled) call.replace(v)
            }
        }
        hooks.add(METHOD_INVOKE) { call ->
            val h = call.receiver as? DvmMethodHandle ?: return@add
            val target = call.args.getOrNull(0)?.takeUnless { it == 0 }
            val args = argList(call.args.getOrNull(1))
            if (h.hostMethod != null) return@add
            val symbol = h.symbol ?: return@add
            if (!hooks.isFrameworkClass(symbol.declClass)) return@add
            // hostExec consults the stubs first; a framework method without one throws StubNotImplemented -> no replace
            val r = runCatching { if (target == null) call.vm.hostExec.invokeStatic(symbol, args) else call.vm.hostExec.invokeInstance(symbol, target, args) }.getOrNull()
            if (r != null && r !== NotHandled) call.replace(r)
        }
    }

    private fun registerArchiveAccess(hooks: ExtHooks) {
        hooks.add(METHOD_INVOKE) { call ->
            val m = (call.receiver as? DvmMethodHandle)?.hostMethod ?: return@add
            if (m.declaringClass != Class::class.java || call.args.getOrNull(0) !is DvmClass) return@add
            val name = argList(call.args.getOrNull(1)).getOrNull(0)?.toString() ?: return@add
            when (m.name) {
                "getResource" -> call.replace(app.resourceUrl(name))
                "getResourceAsStream" -> call.replace(app.resourceBytes(name)?.let { ByteArrayInputStream(it) })
            }
        }
        for (ctor in listOf("(Ljava/lang/String;)V", "(Ljava/io/File;)V", "(Ljava/io/File;I)V", "(Ljava/lang/String;Ljava/nio/charset/Charset;)V")) {
            hooks.add("Ljava/util/zip/ZipFile;-><init>$ctor") { call -> call.replace(null) }
        }
        hooks.add("Ljava/util/zip/ZipFile;->getEntry") { call ->
            val name = call.args.getOrNull(0) as? String ?: return@add
            val bytes = app.resourceBytes(name) ?: return@add call.replace(null)
            call.replace(DvmObject(ZIP_ENTRY).apply { fields[ZIP_ENTRY_NAME] = name; fields[ZIP_ENTRY_SIZE] = bytes.size.toLong() })
        }
        hooks.add("Ljava/util/zip/ZipFile;->getInputStream") { call ->
            val entry = call.args.getOrNull(0) as? DvmObject ?: return@add
            val name = entry.fields[ZIP_ENTRY_NAME] as? String ?: return@add
            app.resourceBytes(name)?.let { call.replace(ByteArrayInputStream(it)) }
        }
        hooks.add("Ljava/util/zip/ZipFile;->close") { call -> call.replace(null) }
        hooks.registerMethod(ZIP_ENTRY, "getName") { r, _ -> (r as? DvmObject)?.fields?.get(ZIP_ENTRY_NAME) ?: NotHandled }
        hooks.registerMethod(ZIP_ENTRY, "getSize") { r, _ -> (r as? DvmObject)?.fields?.get(ZIP_ENTRY_SIZE) ?: NotHandled }
    }

    private fun argList(v: Any?): List<Any?> = (v as? Array<*>)?.toList() ?: emptyList()

    companion object {
        const val METHOD_INVOKE = "Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;"


        private const val ZIP_ENTRY = "Ljava/util/zip/ZipEntry;"
        private const val ZIP_ENTRY_NAME = "$ZIP_ENTRY.name"
        private const val ZIP_ENTRY_SIZE = "$ZIP_ENTRY.size"

        private val FIELD_GETTERS = listOf(
            "get(Ljava/lang/Object;)Ljava/lang/Object;", "getInt(Ljava/lang/Object;)I", "getLong(Ljava/lang/Object;)J",
            "getBoolean(Ljava/lang/Object;)Z", "getShort(Ljava/lang/Object;)S", "getByte(Ljava/lang/Object;)B",
            "getChar(Ljava/lang/Object;)C", "getFloat(Ljava/lang/Object;)F", "getDouble(Ljava/lang/Object;)D",
        )
        private val SYSTEM_PROPERTIES = mapOf(
            "java.io.tmpdir" to "/data/data/{pkg}/cache",
            "java.vm.version" to "2.1.0",
            "os.arch" to "aarch64",
            "user.dir" to "/",
        )
    }

}
