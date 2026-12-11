package jadx.emu.ext.dexguard

import jadx.api.JadxArgs
import jadx.api.JadxDecompiler
import jadx.plugins.emu.api.Hooks
import jadx.plugins.emu.exec.EngineContext
import jadx.plugins.emu.exec.ExecLimits
import jadx.plugins.emu.exec.HostBoundary
import jadx.plugins.emu.exec.DvmClass
import jadx.plugins.emu.exec.runtime.UnknownVal
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.slf4j.helpers.NOPLogger
import java.nio.ByteBuffer

/**
 * `DexFile.loadClass(name, loader)` searches only that DexFile and returns null when the class is not
 * in it (ART). A loader initializer probes for a class this way and branches on null (FaceTec 10.0.30
 * `ptc.<clinit>@1b7b` and `bf.<clinit>@17dc` ask a DexFile built from a dex they just loaded for a
 * class it does not define). When the DexFile was built from bytes that are all known, the answer is
 * proven: the class, or null. Only a DexFile of unknown content may answer Unknown.
 */
class DexFileLoadClassTest {
    private val hooks = ExtHooks(Hooks())
    private val limits = ExecLimits(maxSteps = 200_000, maxMillis = 5_000, maxDepth = 32)

    // probe(buf, name): new DexFile(buf) reflectively, then DexFile.loadClass(name, null) reflectively.
    private val app = EmuTestDex.assemble(
        EmuTestDex.cls("LApp;", EmuTestDex.staticMethod("probe(Ljava/nio/ByteBuffer;Ljava/lang/String;)Ljava/lang/Object;", 8, """
            const-string v0, "dalvik.system.DexFile"
            invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
            move-result-object v0
            const/4 v1, 1
            new-array v2, v1, [Ljava/lang/Class;
            const-class v3, Ljava/nio/ByteBuffer;
            const/4 v4, 0
            aput-object v3, v2, v4
            invoke-virtual {v0, v2}, Ljava/lang/Class;->getConstructor([Ljava/lang/Class;)Ljava/lang/reflect/Constructor;
            move-result-object v2
            new-array v3, v1, [Ljava/lang/Object;
            aput-object p0, v3, v4
            invoke-virtual {v2, v3}, Ljava/lang/reflect/Constructor;->newInstance([Ljava/lang/Object;)Ljava/lang/Object;
            move-result-object v5
            const/4 v1, 2
            new-array v2, v1, [Ljava/lang/Class;
            const-class v3, Ljava/lang/String;
            aput-object v3, v2, v4
            const-string v3, "java.lang.ClassLoader"
            invoke-static {v3}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
            move-result-object v3
            const/4 v6, 1
            aput-object v3, v2, v6
            const-string v3, "loadClass"
            invoke-virtual {v0, v3, v2}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
            move-result-object v0
            new-array v2, v1, [Ljava/lang/Object;
            aput-object p1, v2, v4
            const/4 v3, 0
            aput-object v3, v2, v6
            invoke-virtual {v0, v5, v2}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
            move-result-object v0
            return-object v0
        """)),
    )

    private val payload = EmuTestDex.bytes(
        EmuTestDex.cls("Lcom/x/Hidden;", EmuTestDex.staticMethod("m()I", 1, """
            const/4 v0, 7
            return v0
        """)),
    )

    private fun probe(name: String): Any? {
        val hidden = HiddenDex(
            app, EngineContext(app, limits, HostBoundary(), hooks.raw), hooks, limits, NOPLogger.NOP_LOGGER,
            { _, _ -> }, AppInfo(JadxDecompiler(JadxArgs())), VirtualFs(), { null }, false,
        ).also { it.register() }
        val vm = hidden.newEntryVm(null, false)
        val m = EmuTestDex.method(app, "LApp;", "probe(Ljava/nio/ByteBuffer;Ljava/lang/String;)Ljava/lang/Object;")
        return vm.invoke(m, listOf(ByteBuffer.wrap(payload), name))
    }

    @Test
    fun aClassTheDexFileDefinesIsReturned() {
        assertEquals(DvmClass("Lcom/x/Hidden;"), probe("com/x/Hidden"))
        assertEquals(DvmClass("Lcom/x/Hidden;"), probe("com.x.Hidden"))
    }

    @Test
    fun aClassTheKnownDexFileDoesNotDefineIsNull() {
        assertNull(probe("com/x/Absent"))
    }

    @Test
    fun aClassFromTheAppButNotFromThisDexFileIsNull() {
        // DexFile.loadClass looks in its own dex only, not in the app or other loaded dexes.
        assertNull(probe("App"))
    }

    @Test
    fun unknownContentStillAnswersUnknown() {
        // Guard for the fix: an Unknown buffer gives no proof, so the probe stays Unknown.
        val hidden = HiddenDex(
            app, EngineContext(app, limits, HostBoundary(), hooks.raw), hooks, limits, NOPLogger.NOP_LOGGER,
            { _, _ -> }, AppInfo(JadxDecompiler(JadxArgs())), VirtualFs(), { null }, false,
        ).also { it.register() }
        val vm = hidden.newEntryVm(null, false)
        val m = EmuTestDex.method(app, "LApp;", "probe(Ljava/nio/ByteBuffer;Ljava/lang/String;)Ljava/lang/Object;")
        assertInstanceOf(UnknownVal::class.java, vm.invoke(m, listOf(UnknownVal("Ljava/nio/ByteBuffer;"), "com/x/Absent")))
    }
}
