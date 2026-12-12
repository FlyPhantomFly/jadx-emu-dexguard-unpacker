package jadx.emu.ext.dexguard

import jadx.plugins.emu.exec.ClassInfo
import jadx.plugins.emu.exec.DvmClass
import jadx.plugins.emu.exec.DvmCtorHandle
import jadx.plugins.emu.exec.DvmField
import jadx.plugins.emu.exec.DvmMethodHandle
import jadx.plugins.emu.exec.EngineContext
import jadx.plugins.emu.exec.ExecLimits
import jadx.plugins.emu.exec.MethodSource
import jadx.plugins.emu.exec.NativeBridge as EngineNativeBridge
import jadx.plugins.emu.exec.Vm
import jadx.plugins.emu.exec.input.DexInputSource
import jadx.plugins.emu.exec.model.DexMethod
import jadx.plugins.emu.exec.runtime.DvmThrowable
import jadx.plugins.emu.exec.runtime.DvmObject
import jadx.plugins.emu.exec.runtime.UnknownVal
import org.slf4j.Logger
import java.nio.ByteBuffer
import java.nio.file.Files

internal class HiddenDex(
    private val base: MethodSource,
    private val engine: EngineContext,
    private val hooks: ExtHooks,
    private val limits: ExecLimits,
    private val log: Logger,
    private val onLoad: (ByteArray, DexInputSource) -> Unit,
    private val app: AppInfo,
    private val vfs: VirtualFs,
    private val nativeBridge: () -> EngineNativeBridge?,
    private val persistVm: Boolean = false,
) {
    private val loaders: MutableSet<Any> = java.util.Collections.newSetFromMap(java.util.IdentityHashMap())
    private val pathLists = java.util.IdentityHashMap<Any, DvmObject>()
    private val appLoader: Any by lazy { newLoader() }
    private val sources = LinkedHashMap<String, DexInputSource>()

    /** The dexes each emulated DexFile of fully known content holds (see [bindDexFile]). */
    private val dexFileSources = java.util.IdentityHashMap<Any, List<DexInputSource>>()

    /**
     * The class table of each app-defined loader object (a ClassLoader subclass in the app's dex): the classes the
     * class linker resolved through it, which on ART are the successful `Class.forName(name, init, loader)` calls.
     * Such a loader cannot define classes on Android, so this is all `findLoadedClass` can find. Weak keys: a run's
     * loaders drop out with the run.
     */
    private val loaderTables: MutableMap<DvmObject, MutableMap<String, Any>> = java.util.Collections.synchronizedMap(java.util.WeakHashMap())

    /** Exposed so DexStreams and NativeBridge see hidden classes too (not just the base dex). */
    val composite: MethodSource = Composite()
    private var hiddenVm: Vm? = null

    fun register() {
        // (1) reflective construction: new Constructor(<loader>).newInstance(new Object[]{ byte[]/ByteBuffer... })
        hooks.add(CTOR_NEW_INSTANCE) { call ->
            val h = call.receiver as? DvmCtorHandle ?: return@add
            if (h.owner !in LOADER_CLASSES) return@add
            val args = (call.args.getOrNull(0) as? Array<*>)?.toList() ?: emptyList()
            val dexes = dexBytesOf(args)
            if (dexes.isEmpty()) return@add
            if (dexes.count { load(it) } > 0 || dexes.any { key(it) in sources }) call.replace(newLoader())
        }
        // (2) DIRECT construction of in-memory loaders (no reflection). Capture only; let the VM build the object.
        // NEEDS-VERIFICATION: exact <init> dispatch through Hooks in jadx-emu. Wrong signatures simply never fire.
        for (sig in IN_MEMORY_CTORS) hooks.add(sig) { call ->
            for (dex in dexBytesOf(call.args)) load(dex)
        }
        // (3) file-path loaders: resolve the path(s) through the virtual FS, then the APK, then load.
        for (sig in FILE_PATH_CTORS) hooks.add(sig) { call ->
            (call.args.getOrNull(0) as? String)?.let { loadFromPathSpec(it) }
        }
        hooks.add(DEXFILE_INIT) { call ->
            val spec = call.args.getOrNull(0) as? String ?: return@add
            bindDexFile(call.receiver, loadFromPathSpec(spec))
        }
        hooks.add(DEXFILE_LOADDEX) { call -> (call.args.getOrNull(0) as? String)?.let { loadFromPathSpec(it) } }

        // (4) in-memory DexFile: direct `new DexFile(buf)`, reflective DexFile(buf / buf[]) construction,
        // and loadClass(name, loader) on the resulting DexFile. The engine fires ctor hooks before its
        // own (denied) host construction, so the dex is captured; loadClass returns the loaded Class.
        hooks.add(DEXFILE_INMEM_CTOR) { call -> bindDexFile(call.receiver, loadKnown(call.args)) }
        hooks.add(CTOR_NEW_INSTANCE) { call ->
            val h = call.receiver as? DvmCtorHandle ?: return@add
            if (h.owner != DEXFILE) return@add
            val inner = (call.args.getOrNull(0) as? Array<*>)?.toList() ?: emptyList()
            if (dexBytesOf(inner).isEmpty()) return@add
            val dexFile = DvmObject(DEXFILE)
            bindDexFile(dexFile, loadKnown(inner))
            call.replace(dexFile)
        }
        hooks.add(DEXFILE_LOADCLASS) { call ->
            (call.args.getOrNull(0) as? String)?.let { name -> dexFileLoadClass(call.receiver, name, call::replace) }
        }
        // name-only: the symbol-only handles carry Object as the return type, so an
        // exact-signature key would never match through the reflective dismantle
        hooks.add("Ldalvik/system/DexFile;->close") { call -> call.replace(null) }
        // (5) append a dex to an existing loader at runtime (hidden BaseDexClassLoader.addDexPath).
        hooks.add(ADD_DEX_PATH) { call -> (call.args.getOrNull(0) as? String)?.let { loadFromPathSpec(it) } }

        // (6) the SAME loader surface reached REFLECTIVELY: the exact-signature hooks above
        // only match direct instructions, and a Method.invoke of the loader's handles bypasses
        // them (the symbol-only decline returned Unknown and the clinit hit the E12-named
        // walls). Registered last so it runs before the symbol-path hook (newest first).
        hooks.add("Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;") { call ->
            val symbol = (call.receiver as? DvmMethodHandle)?.symbol ?: return@add
            if (symbol.declClass != DEXFILE) return@add
            // the outer invoke's args are (target, varargs) - the loadDex/loadClass arguments
            // are inside the varargs array
            val inner = (call.args.getOrNull(1) as? Array<*>)?.toList() ?: emptyList()
            when (symbol.name) {
                "loadDex", "openDexFile" -> {
                    val dexFile = DvmObject(DEXFILE)
                    (inner.getOrNull(0) as? String)?.let { bindDexFile(dexFile, loadFromPathSpec(it)) }
                    call.replace(dexFile)
                }
                "loadClass" -> (inner.getOrNull(0) as? String)?.let { name -> dexFileLoadClass(call.args.getOrNull(0), name, call::replace) }
            }
        }

        // ClassLoader.findLoadedClass as ART's VMClassLoader.findLoadedClass answers it. An app-defined loader: its class
        // table (see loaderTables), else null. A dex loader (the stand-ins in `loaders`): a class its dex files or its
        // parent chain define, else null (the dexes are the run's composite, as for loadClass below). A null name throws
        // NullPointerException. Unknown names, and platform names the host cannot vouch for, are left alone.
        hooks.add(FIND_LOADED_CLASS) { call ->
            val loader = call.receiver ?: return@add
            val appDefined = loader is DvmObject && isLoader(loader)
            if (!appDefined && loader !in loaders) return@add
            val name = call.args.getOrNull(0)
            if (name == null) throw DvmThrowable("Ljava/lang/NullPointerException;", "name == null")
            if (name !is String) return@add
            if (appDefined) { call.replace(loaderTables[loader]?.get(name)); return@add }
            if (name.startsWith("[")) return@add
            val desc = "L" + name.replace('.', '/') + ";"
            when {
                composite.classInfo(desc) != null -> call.replace(DvmClass(desc))
                desc.startsWith("Ljava/") || desc.startsWith("Ljavax/") ->
                    if (runCatching { jadx.plugins.emu.exec.hostClass(desc) }.isSuccess) call.replace(DvmClass(desc)) else call.replace(null)
                BOOT_PREFIXES.any { desc.startsWith(it) } -> return@add
                else -> call.replace(null)
            }
        }
        hooks.addReturn(FOR_NAME_LOADER) { call, result ->
            val loader = call.args.getOrNull(2) as? DvmObject
            val name = call.args.getOrNull(0) as? String
            if (loader != null && name != null && result is DvmClass && isLoader(loader)) {
                loaderTables.getOrPut(loader) { java.util.concurrent.ConcurrentHashMap() }[name] = result
            }
            result
        }
        hooks.add("Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;") { call ->
            if (call.receiver?.let { isLoader(it) } != true) return@add
            val name = call.args.getOrNull(0) as? String ?: return@add
            loaderClass(name)?.let { call.replace(it) }
        }
        hooks.add(HostShims.METHOD_INVOKE) { call ->
            val h = call.receiver as? DvmMethodHandle ?: return@add
            val hm = h.hostMethod
            if (hm != null) {
                val target = call.args.getOrNull(0)
                val args = (call.args.getOrNull(1) as? Array<*>)?.toList() ?: emptyList()
                when {
                    hm.declaringClass == Class::class.java && hm.name == "getClassLoader" && target is DvmClass -> call.replace(appLoader)
                    hm.name == "loadClass" && target != null && isLoader(target) ->
                        (args.getOrNull(0) as? String)?.let { n ->
                            // thrown by the invoked loadClass, so Method.invoke wraps it as ART does
                            val c = try { loaderClass(n) } catch (t: DvmThrowable) {
                                val cause = t.obj as? Throwable
                                throw DvmThrowable("Ljava/lang/reflect/InvocationTargetException;", null, java.lang.reflect.InvocationTargetException(cause))
                            }
                            c?.let { call.replace(it) }
                        }
                }
                return@add
            }
            val symbol = h.symbol ?: return@add
            // E14: the unmarked null encoding already arrived as null (the engine reads it with
            // the register mark at the invoke site); a marked Integer 0 is a real boxed zero.
            val target = call.args.getOrNull(0)
            val argArr = call.args.getOrNull(1)
            // E14: a marked non-array in the varargs slot is not the null encoding - decline and
            // let the engine handle it (it returns Unknown, as before E13).
            val args = when (argArr) {
                null -> emptyList()
                is Array<*> -> argArr.toList()
                else -> return@add
            }
            val m = resolve(symbol.declClass, symbol.name, symbol.argTypes) ?: return@add
            // E13: ART's reflective access checks on this path. An Unknown receiver or argument
            // never throws and leaves the call alone (the engine keeps its handling).
            val unknown = target is UnknownVal || args.any { it is UnknownVal }
            if (!unknown && !checkReflectAccess(m, target, args)) return@add
            call.replace(vmFor(call.vm, m.declClass).invoke(m, args, if (m.isStatic) null else target))
        }
        hooks.add(CTOR_NEW_INSTANCE) { call ->
            val h = call.receiver as? DvmCtorHandle ?: return@add
            if (!isHidden(h.owner)) return@add
            val args = (call.args.getOrNull(0) as? Array<*>)?.toList() ?: emptyList()
            val cands = composite.methodsByName(h.owner, "<init>")
            // E13: the exact parameter types only - the same-arity fallback built the wrong object.
            val init = cands.firstOrNull { it.ref.argTypes == h.params } ?: return@add
            // E13: an abstract class throws InstantiationException; the arity and argument types
            // are checked like Method.invoke's. An Unknown argument never throws.
            val unknown = args.any { it is UnknownVal }
            if (!unknown) {
                val info = composite.classInfo(h.owner)
                if (info != null && info.accessFlags and 0x0400 != 0) {
                    throw DvmThrowable("Ljava/lang/InstantiationException;", "abstract class ${h.owner} cannot be constructed")
                }
                if (!checkReflectAccess(init, null, args, ctor = true)) return@add
            }
            val obj = DvmObject(h.owner)
            vmFor(call.vm, h.owner).invoke(init, args, obj)
            call.replace(obj)
        }
        for (getter in GETTERS) {
            hooks.add("Ljava/lang/reflect/Field;->$getter") { call ->
                val f = call.receiver as? DvmField ?: return@add
                if (f.ref.declClass == BASE_LOADER && f.ref.name == "pathList") {
                    val target = call.args.getOrNull(0)
                    if (target != null && target in loaders) call.replace(pathListOf(target))
                    return@add
                }
                if (!isHidden(f.ref.declClass)) return@add
                val meta = composite.classInfo(f.ref.declClass)?.fields?.firstOrNull { it.ref.name == f.ref.name } ?: return@add
                val v = if (meta.isStatic) {
                    val vm = vmFor(call.vm, f.ref.declClass)
                    vm.ensureClinit(f.ref.declClass)
                    vm.staticsOf(f.ref.declClass)[meta.ref.key]
                } else {
                    (call.args.getOrNull(0) as? DvmObject)?.fields?.get(meta.ref.key)
                }
                call.replace(v)
            }
        }
    }

    val loadedCount: Int get() = sources.size

    fun isHidden(desc: String): Boolean = sources.values.any { it.classInfo(desc) != null }

    /** Feed externally-recovered bytes (e.g. from CryptoCapture) through the same load+dump pipeline. */
    fun feedDecrypted(bytes: ByteArray) {
        for (dex in DexBytes.extract(bytes)) load(dex)
    }

    /** Run a method that lives in a hidden dex on the composite VM (used by the multi-stage fixpoint). */
    fun invokeHidden(method: DexMethod, args: List<Any?>): Boolean {
        val receiver = if (method.isStatic) null else DvmObject(method.declClass)
        return runCatching { vm().invoke(method, args, receiver); warnIfCut("${method.declClass}#${method.ref.name}"); true }
            .getOrElse { log.warn("hidden {}#{} failed: {}", method.declClass, method.ref.name, it.toString()); false }
    }

    /** Invoke a method on the composite VM with an explicit receiver and return its value (for DecryptCapture). */
    fun invokeValue(method: DexMethod, args: List<Any?>, receiver: Any?): Any? =
        runCatching { vm().invoke(method, args, receiver).also { warnIfCut("${method.declClass}#${method.ref.name}") } }.getOrNull()

    /** Vm.invoke swallows deadline aborts, so surface them (a cut-off run silently loses later dex). */
    private fun warnIfCut(what: String) {
        if (hiddenVm?.deadlineExceeded() == true) {
            log.warn("hidden {}: HIT the maxMillis={} ms limit - run CUT OFF; raise maxMillis", what, limits.maxMillis)
            Telemetry.event("limit", "hidden $what hit maxMillis=${limits.maxMillis}")
        }
    }

    private fun isLoader(v: Any): Boolean = v in loaders || (v is DvmObject && extendsHost(v.type, ClassLoader::class.java))

    private fun extendsHost(type: String, host: Class<*>): Boolean {
        var cur: String? = type
        while (cur != null) {
            val info = composite.classInfo(cur) ?: return runCatching { host.isAssignableFrom(jadx.plugins.emu.exec.hostClass(cur)) }.getOrDefault(false)
            cur = info.superType
        }
        return false
    }

    /**
     * What a stand-in loader's `loadClass` answers for [name], as ART's parent-first delegation does: a `java.` or
     * `javax.` class the host has is that class (the boot parent); a class of the app's dex files comes from the
     * composite. Another boot-classpath name is left to the engine (null here). Any other name is defined by no dex
     * the loader can reach, so it throws ClassNotFoundException, never a null `Class`.
     */
    private fun loaderClass(name: String): DvmClass? {
        if (name.startsWith("[")) return null
        val desc = "L" + name.replace('.', '/') + ";"
        if ((desc.startsWith("Ljava/") || desc.startsWith("Ljavax/")) && runCatching { jadx.plugins.emu.exec.hostClass(desc) }.isSuccess) return DvmClass(desc)
        classNamed(name)?.let { return it }
        if (BOOT_PACKAGES.any { desc.startsWith(it) }) return null
        throw DvmThrowable("Ljava/lang/ClassNotFoundException;", name, ClassNotFoundException(name))
    }

    private fun classNamed(name: String): DvmClass? {
        val desc = "L" + name.replace('.', '/') + ";"
        return if (composite.classInfo(desc) != null) DvmClass(desc) else null
    }

    private fun newLoader(): Any = java.net.URLClassLoader(emptyArray()).also { loaders += it }

    private fun pathListOf(loader: Any): DvmObject = pathLists.getOrPut(loader) {
        DvmObject(PATH_LIST).apply {
            fields["$PATH_LIST.dexElements"] = arrayOfNulls<Any?>(0)
            fields["$PATH_LIST.nativeLibraryPathElements"] = arrayOfNulls<Any?>(0)
            fields["$PATH_LIST.nativeLibraryDirectories"] = ArrayList<Any?>()
            fields["$PATH_LIST.systemNativeLibraryDirectories"] = ArrayList<Any?>()
            fields["$PATH_LIST.definingContext"] = loader
        }
    }

    /**
     * The VM a reflective call into a hidden class runs in: the caller's, as on a device, when its source can see the
     * class (the unpacker's entry VMs read the live composite), so the call shares the caller's statics and
     * initialized classes; otherwise the hidden VM.
     */
    private fun vmFor(caller: Vm, declClass: String): Vm = if (caller.source.classInfo(declClass) != null) caller else vm()

    private fun vm(): Vm {
        hiddenVm?.let { return it }
        val v = newCompositeVm(nativeBridge(), true)
        hiddenVm = v
        return v
    }

    /**
     * A VM over the live composite source (hidden dexes loaded during the run included).
     *
     * The sweep's entry points need this: a loader class initializer decrypts a dex, loads it, and
     * then resolves a class from it by name in the same run (`Class.forName` + `getMethod` +
     * `Method.invoke`). A VM built over the engine's app-only source fabricates a symbol-only
     * handle for the not-yet-visible hidden class, the invoke returns Unknown, and the initializer
     * aborts on the first branch of that value (the 10.1.320 `kkSS` wall).
     */
    fun newEntryVm(nativeBridge: EngineNativeBridge?, androidEnvUnknown: Boolean): Vm =
        newCompositeVm(nativeBridge, androidEnvUnknown)

    private fun newCompositeVm(nativeBridge: EngineNativeBridge?, androidEnvUnknown: Boolean): Vm {
        val ec = EngineContext(composite, limits, engine.host, hooks.raw)
        // This context is private to these VMs: its diagnostics go to EngineDiagnostics, not the engine's log sink.
        ec.diagnostics.clear()
        ec.diagnostics.addAll(EngineDiagnostics.sinks())
        return EngineCompat.newVm(ec, limits, nativeBridge, hooks.raw, androidEnvUnknown)
    }

    private fun resolve(owner: String, name: String, argTypes: List<String>): DexMethod? {
        if (!isHidden(owner)) return null
        var cur: String? = owner
        while (cur != null) {
            val cands = composite.methodsByName(cur, name)
            cands.firstOrNull { it.ref.argTypes == argTypes }?.let { return it }
            cur = composite.classInfo(cur)?.superType
        }
        Telemetry.unresolved("$owner->$name")
        return null
    }

    /** Dexes (by sha-256) a load reached again after an earlier load in this session; the unpacker clears it per run. */
    val seenAgain: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()

    private fun load(bytes: ByteArray): Boolean {
        val k = key(bytes)
        if (k in sources) { seenAgain.add(k); return false }
        val tmp = Files.createTempFile("jadx-emu-hidden", ".dex")
        return try {
            Files.write(tmp, bytes)
            val src = DexInputSource.load(tmp.toFile())
            sources[k] = src
            // Default: drop the VM so the next run rebuilds with fresh statics. Persist: keep it (and its
            // accumulated clinit state) - Composite growth is seen live and maxMillis is per-invoke, so later
            // stages still resolve the new classes and get a fresh time budget, without re-running clinits.
            if (!persistVm) hiddenVm = null
            log.info("loaded hidden dex, {} bytes, {} classDefs, {} methods", bytes.size, DexBytes.classDefCount(bytes), src.allMethods().size)
            Telemetry.count("dex.loaded")
            Telemetry.event("dex", "loaded ${bytes.size}B, ${DexBytes.classDefCount(bytes)} classDefs")
            onLoad(bytes, src)
            true
        } catch (e: Exception) {
            log.warn("cannot parse hidden dex ({} bytes): {}", bytes.size, e.toString())
            false
        } finally {
            Files.deleteIfExists(tmp)
        }
    }

    /**
     * Resolve a dalvik path spec (colon-separated) from the virtual FS or the APK, then load every DEX found.
     * Returns the sources of every dex the spec names, or null when any path did not resolve or parse
     * (the content is then not fully known).
     */
    private fun loadFromPathSpec(spec: String): List<DexInputSource>? {
        val out = ArrayList<DexInputSource>()
        var complete = true
        // As ART's DexPathList: split on ':' and skip empty elements, nothing else. A file name may end in
        // spaces or invisible characters, and trimming it would name another file.
        for (path in spec.split(':')) {
            if (path.isEmpty()) continue
            val bytes = vfs.read(path)
                ?: app.resourceBytes(path.substringAfterLast('!').trimStart('/'))
            if (bytes == null) { complete = false; continue }
            val dexes = DexBytes.extract(bytes)
            if (dexes.isEmpty()) complete = false
            for (dex in dexes) { load(dex); sources[key(dex)]?.let { out += it } ?: run { complete = false } }
        }
        return out.takeIf { complete && it.isNotEmpty() }
    }

    /**
     * Load the dexes in a DexFile constructor's [args] and return their sources, or null when the
     * content is not fully known (an Unknown argument or element, or a dex that did not parse).
     */
    private fun loadKnown(args: List<Any?>): List<DexInputSource>? {
        fun unknown(v: Any?): Boolean = v is UnknownVal || (v is Array<*> && v.any { unknown(it) })
        val dexes = dexBytesOf(args)
        val out = dexes.map { load(it); sources[key(it)] }
        if (args.any { unknown(it) } || out.isEmpty() || out.any { it == null }) return null
        return out.filterNotNull()
    }

    /** Remember which dexes an emulated DexFile holds, when its content is fully known. */
    private fun bindDexFile(dexFile: Any?, srcs: List<DexInputSource>?) {
        if (dexFile is DvmObject && srcs != null) dexFileSources[dexFile] = srcs
    }

    /**
     * `DexFile.loadClass(name, loader)` as on ART: it searches only that DexFile and returns null when
     * the class is not there. A DexFile of known content answers the class or null; one whose content
     * is not known resolves the name across the composite source, and declines when it is not there.
     */
    private fun dexFileLoadClass(dexFile: Any?, name: String, replace: (Any?) -> Unit) {
        val desc = "L" + name.replace('.', '/') + ";"
        val srcs = dexFileSources[dexFile]
        if (srcs != null) {
            replace(if (srcs.any { it.classInfo(desc) != null }) DvmClass(desc) else null)
            return
        }
        classNamed(name)?.let { replace(it) }
    }

    private fun dexBytesOf(args: List<Any?>): List<ByteArray> = args.flatMap { a ->
        when (a) {
            is ByteBuffer -> DexBytes.extract(bufferBytes(a))
            is ByteArray -> DexBytes.extract(a)
            is Array<*> -> a.flatMap {
                when (it) {
                    is ByteBuffer -> DexBytes.extract(bufferBytes(it))
                    is ByteArray -> DexBytes.extract(it)
                    else -> emptyList()
                }
            }
            else -> emptyList()
        }
    }

    private fun bufferBytes(b: ByteBuffer): ByteArray {
        val d = b.duplicate()                       // respect position..limit (not the whole buffer)
        return ByteArray(d.remaining()).also { d.get(it) }
    }

    private fun key(bytes: ByteArray): String = DexBytes.sha256(bytes)


    /**
     * E13: ART's reflective access checks for one resolved method and a reflective argument list.
     * Throws the ART error as a DvmThrowable (the hook machinery rethrows it to the emulated
     * try/catch). Returns false when the caller should leave the call alone. At this boundary an
     * Integer 0 receiver or argument array is the dalvik null encoding; an Unknown argument never
     * throws.
     */
    private fun checkReflectAccess(m: DexMethod, receiver: Any?, args: List<Any?>, ctor: Boolean = false): Boolean {
        if (receiver is UnknownVal || args.any { it is UnknownVal }) return false
        // E14: the null encoding already arrived as null (the engine's mark-aware read);
        // a marked Integer 0 receiver is a real boxed zero and gets the assignability check.
        // A CONSTRUCTOR has no receiver argument: the receiver is the object being constructed,
        // so the receiver checks do not apply (the E13 spec checks the ctor by arity, argument
        // types and abstractness only).
        val recv = if (m.isStatic || ctor) null else receiver
        if (!m.isStatic && !ctor) {
            if (recv == null) throw DvmThrowable("Ljava/lang/NullPointerException;", "reflective invoke of ${m.declClass}->${m.ref.name} on a null receiver")
            if (assignabilityOf(recv, m.declClass) == Assignability.NO) throw DvmThrowable("Ljava/lang/IllegalArgumentException;", "receiver ${recv?.javaClass?.simpleName} is not assignable to ${m.declClass} for ->${m.ref.name}")
        }
        if (args.size != m.ref.argTypes.size) {
            throw DvmThrowable("Ljava/lang/IllegalArgumentException;", "Wrong number of arguments; expected ${m.ref.argTypes.size}, got ${args.size} for ${m.declClass}->${m.ref.name}")
        }
        m.ref.argTypes.forEachIndexed { i, t ->
            val v = args[i]
            if (v is UnknownVal) return false
            if (v == null) {
                if (t.length == 1 && t != "V") throw DvmThrowable("Ljava/lang/IllegalArgumentException;", "argument $i for primitive $t of ${m.declClass}->${m.ref.name} is null")
                return@forEachIndexed
            }
            if (t.length == 1 && t != "V") {
                val ok = when (t) {
                    "I" -> v is Int; "J" -> v is Long; "Z" -> v is Boolean; "B" -> v is Byte
                    "S" -> v is Short; "C" -> v is Char; "F" -> v is Float; "D" -> v is Double
                    else -> true
                }
                if (!ok) throw DvmThrowable("Ljava/lang/IllegalArgumentException;", "argument $i is ${v.javaClass.simpleName}, expected $t for ${m.declClass}->${m.ref.name}")
            } else if (t.startsWith("L") || t.startsWith("[")) {
                // E14: throw only on a proven mismatch; an unresolvable chain proceeds
                if (assignabilityOf(v, t) == Assignability.NO) {
                    throw DvmThrowable("Ljava/lang/IllegalArgumentException;", "argument $i is not assignable to $t for ${m.declClass}->${m.ref.name}")
                }
            }
        }
        return true
    }

    /**
     * E14: three-valued assignability (mirrors the engine's rule): YES/NO are proven only when
     * every class on the walked chain resolves - from the composite source (hidden dexes
     * included) or, for classes the composite lacks, from the host JVM. A class missing from
     * both gives UNKNOWN, and the check proceeds instead of throwing. Superclasses AND
     * interfaces on both tiers.
     */
    private fun assignabilityOf(v: Any?, t: String): Assignability {
        val start = valueTypeOf(v) ?: return Assignability.UNKNOWN
        return typeAssignability(start, t)
    }

    private fun typeAssignability(start: String, t: String): Assignability {
        if (t == "Ljava/lang/Object;") return Assignability.YES
        if (start == t) return Assignability.YES
        if (t.startsWith("[")) {
            if (!start.startsWith("[")) return Assignability.NO
            val ve = start.substring(1); val te = t.substring(1)
            if (ve.length == 1 && te.length == 1) return if (ve == te) Assignability.YES else Assignability.NO
            if (ve.length == 1 || te.length == 1) return Assignability.UNKNOWN
            return typeAssignability(ve, te)
        }
        if (start.startsWith("[")) return Assignability.NO
        if (start.length == 1 || t.length == 1) return Assignability.UNKNOWN
        val seen = HashSet<String>()
        val stack = ArrayDeque<String>()
        stack.addLast(start)
        while (stack.isNotEmpty()) {
            val cur = stack.removeLast()
            if (!seen.add(cur)) continue
            if (cur == t) return Assignability.YES
            val info = composite.classInfo(cur)
            if (info != null) {
                info.superType?.let { stack.addLast(it) }
                info.interfaces.forEach { stack.addLast(it) }
                continue
            }
            val hc = runCatching { jadx.plugins.emu.exec.hostClass(cur) }.getOrNull() ?: return Assignability.UNKNOWN
            hc.superclass?.let { stack.addLast(hostDesc(it)) }
            hc.interfaces.forEach { stack.addLast(hostDesc(it)) }
        }
        return Assignability.NO
    }

    private fun valueTypeOf(v: Any?): String? = when (v) {
        is DvmObject -> v.type
        is DvmClass -> "Ljava/lang/Class;"
        is DvmMethodHandle -> "Ljava/lang/reflect/Method;"
        is DvmCtorHandle -> "Ljava/lang/reflect/Constructor;"
        is DvmField -> "Ljava/lang/reflect/Field;"
        is String -> "Ljava/lang/String;"
        is Array<*> -> "[Ljava/lang/Object;"
        null, is UnknownVal -> null
        else -> null
    }

    private fun hostDesc(c: Class<*>): String = when {
        c.isArray -> "[" + hostDesc(c.componentType)
        c == java.lang.Void.TYPE -> "V"
        c == java.lang.Integer.TYPE -> "I"; c == java.lang.Long.TYPE -> "J"; c == java.lang.Boolean.TYPE -> "Z"
        c == java.lang.Byte.TYPE -> "B"; c == java.lang.Character.TYPE -> "C"; c == java.lang.Short.TYPE -> "S"
        c == java.lang.Float.TYPE -> "F"; c == java.lang.Double.TYPE -> "D"
        else -> "L" + c.name.replace('.', '/') + ";"
    }

    /** E14: the outcome of a proven-or-unknown assignability walk. */
    private enum class Assignability { YES, NO, UNKNOWN }

    private inner class Composite : MethodSource {
        override fun method(classDesc: String, shortId: String): DexMethod? =
            sources.values.firstNotNullOfOrNull { it.method(classDesc, shortId) } ?: base.method(classDesc, shortId)

        override fun classInfo(classDesc: String): ClassInfo? =
            sources.values.firstNotNullOfOrNull { it.classInfo(classDesc) } ?: base.classInfo(classDesc)

        override fun methodsByName(classDesc: String, name: String): List<DexMethod> =
            sources.values.firstOrNull { it.classInfo(classDesc) != null }?.methodsByName(classDesc, name) ?: base.methodsByName(classDesc, name)

        override fun methodsOf(classDesc: String): List<DexMethod> =
            sources.values.firstOrNull { it.classInfo(classDesc) != null }?.methodsOf(classDesc) ?: base.methodsOf(classDesc)

        override fun allMethods(): List<DexMethod> = sources.values.flatMap { it.allMethods() } + base.allMethods()

        override fun isNative(classDesc: String, shortId: String): Boolean =
            sources.values.firstOrNull { it.classInfo(classDesc) != null }?.isNative(classDesc, shortId) ?: base.isNative(classDesc, shortId)
    }

    private companion object {
        const val BASE_LOADER = "Ldalvik/system/BaseDexClassLoader;"
        /** Packages of the device's boot class path: their classes come from the boot parent, not the app's dex. */
        val BOOT_PACKAGES = listOf(
            "Ljava/", "Ljavax/", "Landroid/", "Ldalvik/", "Llibcore/", "Lsun/", "Lcom/android/", "Lorg/apache/harmony/",
            "Lorg/apache/http/", "Lorg/json/", "Lorg/w3c/", "Lorg/xml/", "Lorg/xmlpull/", "Ljdk/",
        )
        const val PATH_LIST = "Ldalvik/system/DexPathList;"
        const val CTOR_NEW_INSTANCE = "Ljava/lang/reflect/Constructor;->newInstance([Ljava/lang/Object;)Ljava/lang/Object;"
        const val DEXFILE_INIT = "Ldalvik/system/DexFile;-><init>(Ljava/lang/String;)V"
        const val DEXFILE_LOADDEX = "Ldalvik/system/DexFile;->loadDex(Ljava/lang/String;Ljava/lang/String;I)Ldalvik/system/DexFile;"
        const val DEXFILE = "Ldalvik/system/DexFile;"
        const val DEXFILE_INMEM_CTOR = "Ldalvik/system/DexFile;-><init>(Ljava/nio/ByteBuffer;)V"
        const val DEXFILE_LOADCLASS = "Ldalvik/system/DexFile;->loadClass(Ljava/lang/String;Ljava/lang/ClassLoader;)Ljava/lang/Class;"
        /** Platform packages besides java and javax: a name here may be a boot class the host does not have. */
        val BOOT_PREFIXES = listOf("Landroid/", "Lcom/android/", "Ldalvik/", "Llibcore/", "Lorg/json/", "Lorg/xml/", "Lorg/w3c/", "Lorg/apache/", "Lsun/")
        const val FIND_LOADED_CLASS = "Ljava/lang/ClassLoader;->findLoadedClass(Ljava/lang/String;)Ljava/lang/Class;"
        const val FOR_NAME_LOADER = "Ljava/lang/Class;->forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;"
        const val ADD_DEX_PATH = "Ldalvik/system/BaseDexClassLoader;->addDexPath(Ljava/lang/String;)V"
        val LOADER_CLASSES = setOf(
            "Ldalvik/system/InMemoryDexClassLoader;", "Ldalvik/system/DexClassLoader;",
            "Ldalvik/system/PathClassLoader;", "Ldalvik/system/BaseDexClassLoader;",
            "Ldalvik/system/DelegateLastClassLoader;",
        )
        val IN_MEMORY_CTORS = listOf(
            "Ldalvik/system/InMemoryDexClassLoader;-><init>(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V",
            "Ldalvik/system/InMemoryDexClassLoader;-><init>([Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V",
            "Ldalvik/system/InMemoryDexClassLoader;-><init>([Ljava/nio/ByteBuffer;Ljava/lang/String;Ljava/lang/ClassLoader;)V",
            "Ldalvik/system/InMemoryDexClassLoader;-><init>(Ljava/nio/ByteBuffer;Ljava/lang/String;Ljava/lang/ClassLoader;)V",
        )
        val FILE_PATH_CTORS = listOf(
            "Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V",
            "Ldalvik/system/PathClassLoader;-><init>(Ljava/lang/String;Ljava/lang/ClassLoader;)V",
            "Ldalvik/system/PathClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V",
            "Ldalvik/system/BaseDexClassLoader;-><init>(Ljava/lang/String;Ljava/io/File;Ljava/lang/String;Ljava/lang/ClassLoader;)V",
            "Ldalvik/system/DelegateLastClassLoader;-><init>(Ljava/lang/String;Ljava/lang/ClassLoader;)V",
            "Ldalvik/system/DelegateLastClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V",
            "Ldalvik/system/DelegateLastClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;Z)V",
        )
        val GETTERS = listOf(
            "get(Ljava/lang/Object;)Ljava/lang/Object;", "getInt(Ljava/lang/Object;)I", "getLong(Ljava/lang/Object;)J",
            "getBoolean(Ljava/lang/Object;)Z", "getShort(Ljava/lang/Object;)S", "getByte(Ljava/lang/Object;)B",
            "getChar(Ljava/lang/Object;)C", "getFloat(Ljava/lang/Object;)F", "getDouble(Ljava/lang/Object;)D",
        )
    }
}
