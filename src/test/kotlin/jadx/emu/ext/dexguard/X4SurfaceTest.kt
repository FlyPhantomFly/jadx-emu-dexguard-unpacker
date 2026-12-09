package jadx.emu.ext.dexguard

import jadx.api.JadxArgs
import jadx.api.JadxDecompiler
import jadx.emu.ext.dexguard.EmuTestDex.cls
import jadx.emu.ext.dexguard.EmuTestDex.staticMethod
import jadx.plugins.emu.api.Hooks
import jadx.plugins.emu.api.MethodCall
import jadx.plugins.emu.exec.DvmCtorHandle
import jadx.plugins.emu.exec.DvmMethodHandle
import jadx.plugins.emu.exec.EngineContext
import jadx.plugins.emu.exec.ExecLimits
import jadx.plugins.emu.exec.HostBoundary
import jadx.plugins.emu.exec.Vm
import jadx.plugins.emu.exec.input.DexInputSource
import jadx.plugins.emu.exec.model.MethodRef
import jadx.plugins.emu.exec.runtime.DvmObject
import jadx.plugins.emu.exec.runtime.UnknownVal
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.slf4j.helpers.NOPLogger
import java.io.File
import java.security.MessageDigest

/**
 * The X4 surface: the dir getters, the File probes, the virtual FS's reflective write slot, the
 * DexFile loader surface, the name-only keys, the deterministic Random, the no-op batch, and the
 * ctor receiver checks. Each test fails on the commit before its fix (see the verification notes
 * in reports/verify-2026-12-06/COMMIT-MAP.md) and pins the sandbox safety: the stubs never touch
 * the host filesystem, and a host path such as /etc/passwd is served from the virtual FS.
 */
class X4SurfaceTest {
    private val limits = ExecLimits(200_000, 30_000L, 32)
    private val op = "Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;"

    private fun app() = AppInfo(JadxDecompiler(JadxArgs()))
    private fun hooks() = ExtHooks(Hooks())

    private fun vm(source: DexInputSource, hooks: ExtHooks): Vm =
        EngineCompat.newVm(EngineContext(source, limits, HostBoundary(), hooks.raw), limits, null, hooks.raw, false)

    private fun hidden(base: jadx.plugins.emu.exec.MethodSource, hooks: ExtHooks, vfs: VirtualFs): HiddenDex =
        HiddenDex(base, EngineContext(base, limits, HostBoundary(), hooks.raw), hooks, limits,
            NOPLogger.NOP_LOGGER, { _, _ -> }, app(), vfs, { null }, false)

    private fun sha256(f: File): String =
        MessageDigest.getInstance("SHA-256").digest(f.readBytes()).joinToString("") { "%02x".format(it) }

    private fun fire(hooks: ExtHooks, descriptor: String, receiver: Any?, vararg args: Any?): MethodCall {
        val call = TestCalls.call(descriptor, receiver, args.toList())
        hooks.fire(descriptor, call)
        return call
    }

    /** [key] is the registration key (it may be name-only); [callDescriptor] is a full method id. */
    private fun fireKey(hooks: ExtHooks, key: String, callDescriptor: String, receiver: Any?, vararg args: Any?): MethodCall {
        val call = TestCalls.call(callDescriptor, receiver, args.toList())
        hooks.fire(key, call)
        return call
    }

    // --- (2) the Application dir getters: distinct, real, writable ---------------------------

    @Test
    fun constructionDoesNotTouchTheJadxRoot() {
        // extension init runs before the jadx root exists; nothing may read app.packageName yet
        org.junit.jupiter.api.Assertions.assertDoesNotThrow { AppContextStubs(app(), DeviceProfile()) }
    }

    @Test
    fun dirGettersReturnTheDevicePaths() {
        val hooks = hooks()
        AppContextStubs(app(), DeviceProfile(), "com.example.app").register(hooks)
        val files = listOf("getFilesDir" to "files", "getCodeCacheDir" to "code_cache", "getCacheDir" to "cache").map { (name, dir) ->
            val handle = DvmMethodHandle(null, null, MethodRef("Landroid/app/Application;", name, emptyList(), "Ljava/lang/Object;"))
            val call = TestCalls.call(op, handle, listOf(DvmObject("Landroid/app/Application;"), emptyArray<Any?>()))
            hooks.fire(op, call)
            assertTrue(call.replaced, name)
            assertInstanceOf(File::class.java, call.result, name)
            assertEquals("/data/user/0/com.example.app/$dir", (call.result as File).path)
            call.result as File
        }
        assertEquals(3, files.toSet().size, "the three dirs must be distinct")
    }

    /** The device-truth table a stock, non-root install answers. */
    @Test
    fun fileProbesFollowTheDeviceTruthTable() {
        val stubs = AppContextStubs(app(), DeviceProfile(), "com.example.app")
        fun q(m: String, path: String) = stubs.fileProbe(m, File(path))

        for (p in listOf(
            "/data/user/0/com.example.app", "/data/data/com.example.app",
            "/data/user/0/com.example.app/files", "/data/data/com.example.app/cache",
            "/storage/emulated/0/Android/data/com.example.app",
            "/storage/emulated/0/Android/data/com.example.app/files",
        )) {
            assertEquals(true, q("exists", p), "$p exists")
            assertEquals(true, q("canRead", p), "$p canRead")
            assertEquals(true, q("canWrite", p), "$p canWrite (app-owned)")
        }
        for (p in listOf("/system", "/system/bin", "/system/lib", "/system/app", "/vendor", "/etc", "/etc/passwd", "/proc")) {
            assertEquals(true, q("exists", p), "$p exists (stock)")
            assertEquals(true, q("canRead", p), "$p canRead (stock)")
            assertEquals(false, q("canWrite", p), "$p is not writable on a stock device")
        }
        for (p in listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sd/xbin/su",
            "/system/app/Superuser.apk", "/system/app/SuperSU.apk", "/system/app/Magisk.apk",
            "/magisk", "/.magisk", "/data/adb/magisk", "/vendor/bin/su",
        )) {
            assertEquals(false, q("exists", p), "$p must not exist")
            assertEquals(false, q("canRead", p), "$p must not be readable")
            assertEquals(false, q("canWrite", p), "$p must not be writable")
        }
        // /data exists but an app cannot read it (0711); /sbin exists only on an old SDK
        assertEquals(true, q("exists", "/data"), "/data exists")
        assertEquals(false, q("canRead", "/data"), "/data is not app-readable")
        assertEquals(false, q("canWrite", "/data"), "/data is not app-writable")
        assertEquals(false, q("exists", "/sbin"), "/sbin is absent on the emulated API 33")
        val api28 = AppContextStubs(app(), DeviceProfile(sdkInt = 28), "com.example.app")
        assertEquals(true, api28.fileProbe("exists", File("/sbin")), "/sbin exists on API 28")
        assertEquals(true, api28.fileProbe("canRead", File("/sbin")), "/sbin is readable on API 28")
        assertEquals(false, api28.fileProbe("canWrite", File("/sbin")), "/sbin is not writable")
        // Build.TAGS answers release-keys
        assertEquals("release-keys", DeviceProfile().tags)
        assertEquals("release-keys", HostShims(app(), DeviceProfile()).buildFieldValue("Landroid/os/Build;", "TAGS"))
        for (p in listOf("/data/data/com.other.app/files", "/tmp/whatever", "/storage/emulated/0/Android/data/com.other.app")) {
            assertEquals(false, q("exists", p), "$p must not exist")
            assertEquals(false, q("canWrite", p), "$p must not be writable")
        }
    }

    // --- (3) the sandbox-truth File probes ---------------------------------------------------

    private val probeApp = cls("LAppP;", staticMethod("file()Ljava/io/File;", 1, """
        const/4 v0, 0
        return-object v0
    """) + staticMethod("go()Ljava/lang/String;", 4, """
        invoke-static {}, LAppP;->file()Ljava/io/File;
        move-result-object v0
        invoke-virtual {v0}, Ljava/io/File;->canWrite()Z
        move-result v1
        if-eqz v1, :nowrite
        invoke-virtual {v0}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;
        move-result-object v0
        return-object v0
        :nowrite
        const-string v0, "denied"
        return-object v0
    """))

    @Test
    fun appDirCanWriteIsAnsweredByTheStub() {
        val hooks = hooks()
        AppContextStubs(app(), DeviceProfile(), "com.example.app").register(hooks)
        // the path does not exist on the host, so only the stub can answer true
        hooks.raw.hookAfter("LAppP;->file()Ljava/io/File;") { replace(File("/data/user/0/com.example.app/files")) }
        val source = EmuTestDex.assemble(probeApp)
        val r = vm(source, hooks).invoke(EmuTestDex.method(source, "LAppP;", "go()Ljava/lang/String;"))
        assertEquals("/data/user/0/com.example.app/files", r)
    }

    // --- (3) sandbox safety: the virtual FS shadows the host, nothing is written -------------

    @Test
    fun virtualFsShadowsEtcPasswdAndTheHostFileIsNeverTouched() {
        val hooks = hooks()
        val vfs = VirtualFs().also { it.register(hooks) }
        vfs.put("/etc/passwd", "virtual".toByteArray())
        assertArrayEquals("virtual".toByteArray(), vfs.read("/etc/passwd"), "the virtual FS answers for the host path")

        val real = File("/etc/passwd")
        val before = sha256(real)
        val payload = "written-by-the-sandbox".toByteArray()
        fire(hooks, "Ljava/io/FileOutputStream;-><init>(Ljava/lang/String;)V", null, "/etc/passwd")
        fire(hooks, "Ljava/io/FileOutputStream;->write([B)V", null, payload)
        fire(hooks, "Ljava/io/FileOutputStream;->close()V", null)

        assertArrayEquals(payload, vfs.read("/etc/passwd"), "the write landed in the virtual FS")
        assertEquals(before, sha256(real), "the real /etc/passwd must be untouched")
    }

    @Test
    fun noRealFileIsCreatedForANewPath() {
        val hooks = hooks()
        val vfs = VirtualFs().also { it.register(hooks) }
        val ghost = File("/etc/jadx-emu-should-not-exist")
        assertFalse(ghost.exists())
        val payload = "ghost".toByteArray()
        fire(hooks, "Ljava/io/FileOutputStream;-><init>(Ljava/lang/String;)V", null, ghost.path)
        fire(hooks, "Ljava/io/FileOutputStream;->write([B)V", null, payload)
        fire(hooks, "Ljava/io/FileOutputStream;->close()V", null)
        assertFalse(ghost.exists(), "no real file may be created")
        assertArrayEquals(payload, vfs.read(ghost.path))
    }

    // --- (4) the virtual FS's reflective write slot ------------------------------------------

    private val reflectiveWriteApp = cls("LAppW;", staticMethod("go()Ljava/lang/String;", 10, """
        const-class v1, Ljava/io/File;
        const/4 v2, 1
        new-array v2, v2, [Ljava/lang/Class;
        const-class v3, Ljava/lang/String;
        const/4 v4, 0
        aput-object v3, v2, v4
        invoke-virtual {v1, v2}, Ljava/lang/Class;->getConstructor([Ljava/lang/Class;)Ljava/lang/reflect/Constructor;
        move-result-object v1
        const/4 v2, 1
        new-array v2, v2, [Ljava/lang/Object;
        const-string v3, "/etc/jadx-emu-reflective"
        const/4 v4, 0
        aput-object v3, v2, v4
        invoke-virtual {v1, v2}, Ljava/lang/reflect/Constructor;->newInstance([Ljava/lang/Object;)Ljava/lang/Object;
        move-result-object v1
        const-class v2, Ljava/io/FileOutputStream;
        const/4 v3, 1
        new-array v3, v3, [Ljava/lang/Class;
        const-class v4, Ljava/io/File;
        const/4 v5, 0
        aput-object v4, v3, v5
        invoke-virtual {v2, v3}, Ljava/lang/Class;->getConstructor([Ljava/lang/Class;)Ljava/lang/reflect/Constructor;
        move-result-object v2
        const/4 v3, 1
        new-array v3, v3, [Ljava/lang/Object;
        const/4 v4, 0
        aput-object v1, v3, v4
        invoke-virtual {v2, v3}, Ljava/lang/reflect/Constructor;->newInstance([Ljava/lang/Object;)Ljava/lang/Object;
        move-result-object v2
        const-class v3, Ljava/io/FileOutputStream;
        const-string v4, "write"
        const/4 v5, 1
        new-array v5, v5, [Ljava/lang/Class;
        const-class v6, [B
        const/4 v7, 0
        aput-object v6, v5, v7
        invoke-virtual {v3, v4, v5}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
        move-result-object v3
        const/4 v4, 3
        new-array v4, v4, [B
        fill-array-data v4, :array_0
        const/4 v5, 1
        new-array v5, v5, [Ljava/lang/Object;
        const/4 v6, 0
        aput-object v4, v5, v6
        invoke-virtual {v3, v2, v5}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
        const-class v3, Ljava/io/FileOutputStream;
        const-string v4, "close"
        const/4 v5, 0
        new-array v5, v5, [Ljava/lang/Class;
        invoke-virtual {v3, v4, v5}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
        move-result-object v3
        const/4 v5, 0
        new-array v5, v5, [Ljava/lang/Object;
        invoke-virtual {v3, v2, v5}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
        const-string v0, "done"
        return-object v0
        :array_0
        .array-data 1
            0x1t
            0x2t
            0x3t
        .end array-data
    """))

    @Test
    fun reflectiveFileOutputStreamWritesOnlyToTheVirtualFs() {
        val hooks = hooks()
        val vfs = VirtualFs().also { it.register(hooks) }
        val source = EmuTestDex.assemble(reflectiveWriteApp)
        val r = vm(source, hooks).invoke(EmuTestDex.method(source, "LAppW;", "go()Ljava/lang/String;"))
        assertEquals("done", r)
        assertArrayEquals(byteArrayOf(1, 2, 3), vfs.read("/etc/jadx-emu-reflective"),
            "the reflective ctor(File) + write + close must reach the virtual FS")
        assertFalse(File("/etc/jadx-emu-reflective").exists(), "no real file may be created")
    }

    // --- (5) the DexFile loader surface, reached reflectively ---------------------------------

    @Test
    fun dexFileLoadDexAndLoadClassThroughTheReflectiveSurface() {
        val hooks = hooks()
        val vfs = VirtualFs()
        val base = EmuTestDex.assemble(cls("LBase;", staticMethod("x()V", 1, "return-void")))
        val hidden = hidden(base, hooks, vfs)
        hidden.register()
        val payload = EmuTestDex.bytes(cls("LHid;", staticMethod("y()I", 1, """
            const/4 v0, 7
            return v0
        """)))
        vfs.put("/payload.dex", payload)

        val load = DvmMethodHandle(null, null,
            MethodRef("Ldalvik/system/DexFile;", "loadDex", listOf("Ljava/lang/String;", "Ljava/lang/String;", "I"), "Ljava/lang/Object;"))
        val call = TestCalls.call(op, load, listOf(null, arrayOf<Any?>("/payload.dex", null, 0)))
        hooks.fire(op, call)
        assertTrue(call.replaced, "loadDex must be served")
        assertEquals(1, hidden.loadedCount, "the payload must load from the virtual FS")
        assertNotNull(hidden.composite.classInfo("LHid;"))

        val loadClass = DvmMethodHandle(null, null,
            MethodRef("Ldalvik/system/DexFile;", "loadClass", listOf("Ljava/lang/String;", "Ljava/lang/ClassLoader;"), "Ljava/lang/Object;"))
        val c2 = TestCalls.call(op, loadClass, listOf(DvmObject("Ldalvik/system/DexFile;"), arrayOf<Any?>("Hid", null)))
        hooks.fire(op, c2)
        assertTrue(c2.replaced, "loadClass must answer from the composite")
        assertEquals("LHid;", (c2.result as jadx.plugins.emu.exec.DvmClass).desc)
    }

    // --- (7) the name-only keys match the symbol handles' placeholder return type -------------

    @Test
    fun nameOnlyKeysMatchSymbolHandlesWithThePlaceholderReturnType() {
        val hooks = hooks()
        HostShims(app(), DeviceProfile()).register(hooks)
        val clock = DvmMethodHandle(null, null,
            MethodRef("Ljava/lang/System;", "currentTimeMillis", emptyList(), "Ljava/lang/Object;"))
        val c = TestCalls.call("Ljava/lang/System;->currentTimeMillis()Ljava/lang/Object;", clock, emptyList())
        hooks.fire("Ljava/lang/System;->currentTimeMillis", c)
        assertTrue(c.replaced, "the name-only key must match the placeholder handle")
        assertTrue(c.result is Long)
        assertTrue((c.result as Long) > 0)

        // the close hook lives in HiddenDex (the loader surface owner)
        val base = EmuTestDex.assemble(cls("LBase;", staticMethod("x()V", 1, "return-void")))
        val vfs = VirtualFs()
        hidden(base, hooks, vfs).register()

        val close = DvmMethodHandle(null, null,
            MethodRef("Ldalvik/system/DexFile;", "close", emptyList(), "Ljava/lang/Object;"))
        val c2 = TestCalls.call("Ldalvik/system/DexFile;->close()V", close, listOf(DvmObject("Ldalvik/system/DexFile;")))
        hooks.fire("Ldalvik/system/DexFile;->close", c2)
        assertTrue(c2.replaced)
        assertNull(c2.result)
    }

    // --- (8) the deterministic Random ---------------------------------------------------------

    @Test
    fun virtualRandomIsDeterministicAndBounded() {
        VirtualRandom.seed(42)
        val a = List(16) { VirtualRandom.nextInt(100) }
        VirtualRandom.seed(42)
        val b = List(16) { VirtualRandom.nextInt(100) }
        assertEquals(a, b)
        assertTrue(a.all { it in 0 until 100 })
        assertEquals(a, a.distinct().ifEmpty { a }, "sanity")
        VirtualRandom.seed(7)
        val bytes = ByteArray(16).also { VirtualRandom.nextBytes(it) }
        assertTrue(bytes.any { it.toInt() != 0 })
    }

    private val randomApp = cls("LAppR2;", staticMethod("go()I", 4, """
        new-instance v0, Ljava/util/Random;
        invoke-direct {v0}, Ljava/util/Random;-><init>()V
        const-wide/16 v2, 5
        invoke-virtual {v0, v2}, Ljava/util/Random;->setSeed(J)V
        const/16 v1, 0x64
        invoke-virtual {v0, v1}, Ljava/util/Random;->nextInt(I)I
        move-result v0
        return v0
    """))

    @Test
    fun randomConstructorSetSeedAndNextIntAnswer() {
        val hooks = hooks()
        HostShims(app(), DeviceProfile()).register(hooks)
        val source = EmuTestDex.assemble(randomApp)
        val r = vm(source, hooks).invoke(EmuTestDex.method(source, "LAppR2;", "go()I"))
        assertTrue(r is Int && r in 0 until 100, "the hooks must answer a real draw, got $r")
    }

    // --- (8) the no-op batch and the ctor-hook register handoff ------------------------------

    @Test
    fun noOpBatchReplacements() {
        val hooks = hooks()
        HostShims(app(), DeviceProfile()).register(hooks)
        // setSeed is a stub (exercised through the Random emulation above); the rest are hooks
        assertNull(fireKey(hooks, "Ljava/lang/Object;-><init>", "Ljava/lang/Object;-><init>()V", DvmObject("Lcom/x/Y;")).also { assertTrue(it.replaced, "Object.<init>") }.result)
        assertNull(fireKey(hooks, "Ljava/io/FilterInputStream;->close", "Ljava/io/FilterInputStream;->close()V", DvmObject("Ljava/io/FilterInputStream;")).also { assertTrue(it.replaced) }.result)
        val tl = fireKey(hooks, "Ljava/lang/ThreadLocal;-><init>", "Ljava/lang/ThreadLocal;-><init>()V", null)
        assertTrue(tl.replaced)
        assertInstanceOf(DvmObject::class.java, tl.result)
    }

    private val threadLocalApp = cls("LAppT;", staticMethod("go()Ljava/lang/String;", 3, """
        new-instance v0, Ljava/lang/ThreadLocal;
        invoke-direct {v0}, Ljava/lang/ThreadLocal;-><init>()V
        const-string v1, "v"
        invoke-virtual {v0, v1}, Ljava/lang/ThreadLocal;->set(Ljava/lang/Object;)V
        invoke-virtual {v0}, Ljava/lang/ThreadLocal;->get()Ljava/lang/Object;
        move-result-object v0
        check-cast v0, Ljava/lang/String;
        return-object v0
    """))

    @Test
    fun ctorHookObjectReplacesTheNewInstancePlaceholder() {
        val hooks = hooks()
        HostShims(app(), DeviceProfile()).register(hooks)
        val source = EmuTestDex.assemble(threadLocalApp)
        assertEquals("v", vm(source, hooks).invoke(EmuTestDex.method(source, "LAppT;", "go()Ljava/lang/String;")))
    }

    // --- (10) the ctor receiver checks: a hidden ctor has no receiver argument --------------

    private val ctorApp = cls("LAppC;", staticMethod("go()Ljava/lang/String;", 4, """
        const-class v0, LHiddenC;
        const/4 v1, 0
        new-array v1, v1, [Ljava/lang/Class;
        invoke-virtual {v0, v1}, Ljava/lang/Class;->getConstructor([Ljava/lang/Class;)Ljava/lang/reflect/Constructor;
        move-result-object v0
        const/4 v1, 0
        new-array v1, v1, [Ljava/lang/Object;
        :try_start
        invoke-virtual {v0, v1}, Ljava/lang/reflect/Constructor;->newInstance([Ljava/lang/Object;)Ljava/lang/Object;
        const-string v0, "ok"
        return-object v0
        :try_end
        .catch Ljava/lang/Throwable; {:try_start .. :try_end} :h
        :h
        move-exception v0
        const-string v0, "caught"
        return-object v0
    """))

    @Test
    fun hiddenConstructorReflectiveInvokeHasNoReceiverCheck() {
        val hooks = hooks()
        val vfs = VirtualFs()
        val base = EmuTestDex.assemble(cls("LBase;", staticMethod("x()V", 1, "return-void")))
        val hidden = hidden(base, hooks, vfs)
        hidden.register()
        hidden.feedDecrypted(EmuTestDex.bytes(cls("LHiddenC;", """
        .method public constructor <init>()V
            .registers 1
            invoke-direct {p0}, Ljava/lang/Object;-><init>()V
            return-void
        .end method
        """)))
        val source = EmuTestDex.assemble(ctorApp)
        assertEquals("ok", vm(source, hooks).invoke(EmuTestDex.method(source, "LAppC;", "go()Ljava/lang/String;")))
    }

    // --- E14: a marked non-array varargs value is not the null encoding ----------------------

    @Test
    fun markedNonArrayVarargsDeclinesInsteadOfNulling() {
        val hooks = hooks()
        val vfs = VirtualFs()
        val base = EmuTestDex.assemble(cls("LBase;", staticMethod("x()V", 1, "return-void")))
        val hidden = hidden(base, hooks, vfs)
        hidden.register()
        hidden.feedDecrypted(EmuTestDex.bytes(cls("LDec14;", staticMethod("d()Ljava/lang/Object;", 1, """
            const-string v0, "ran"
            return-object v0
        """))))
        val handle = DvmMethodHandle(null, null, MethodRef("LDec14;", "d", emptyList(), "Ljava/lang/Object;"))
        // Integer 0 (the MARKED case at this boundary: the engine did not null it) in the
        // varargs slot: not an array, so the hook must decline and leave the call alone
        val call = TestCalls.call(op, handle, listOf(null, 0))
        hooks.fire(op, call)
        assertFalse(call.replaced, "a marked non-array varargs value is not the null encoding")
    }
}
