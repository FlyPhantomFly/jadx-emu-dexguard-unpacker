package jadx.emu.ext.dexguard

import jadx.api.JadxArgs
import jadx.api.JadxDecompiler
import jadx.plugins.emu.api.Hooks
import jadx.plugins.emu.exec.EngineContext
import jadx.plugins.emu.exec.ExecLimits
import jadx.plugins.emu.exec.HostBoundary
import jadx.plugins.emu.exec.Vm
import jadx.plugins.emu.exec.runtime.DvmObject
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.slf4j.helpers.NOPLogger

/**
 * A dex override reached through the stream shim runs in the runtime that called it, as on a device:
 * a reflective Method.invoke of a host method on a dex object, and a host read of an emulated stream,
 * both execute the dex code in the calling VM. That VM sees the hidden dexes loaded during the run, so
 * the override's own static calls resolve to its own class (FaceTec's loader `loadClass` calling its
 * static string decoder). A separate VM over the app-only source sent those calls to the host.
 */
class DexStreamsCallerVmTest {
    private val hooks = ExtHooks(Hooks())
    private val limits = ExecLimits(maxSteps = 200_000, maxMillis = 5_000, maxDepth = 32)

    private val app = EmuTestDex.assemble(
        // Reflectively calls Object.toString() on a hidden object, as an app calls ClassLoader.loadClass on its loader.
        EmuTestDex.cls("LApp;", EmuTestDex.staticMethod("go()Ljava/lang/String;", 4, """
            new-instance v0, LH;
            invoke-direct {v0}, LH;-><init>()V
            const-class v1, Ljava/lang/Object;
            const-string v2, "toString"
            const/4 v3, 0
            new-array v3, v3, [Ljava/lang/Class;
            invoke-virtual {v1, v2, v3}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
            move-result-object v1
            const/4 v3, 0
            invoke-virtual {v1, v0, v3}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
            move-result-object v1
            check-cast v1, Ljava/lang/String;
            return-object v1
        """) + EmuTestDex.staticMethod("stream(Ljava/io/InputStream;)Ljava/io/InputStream;", 2, """
            new-instance v0, LHS;
            invoke-direct {v0, p0}, LHS;-><init>(Ljava/io/InputStream;)V
            return-object v0
        """)),
    )

    private val hiddenBytes = EmuTestDex.bytes(
        EmuTestDex.cls("LH;", """
            .method public constructor <init>()V
                .registers 1
                invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                return-void
            .end method
            .method public toString()Ljava/lang/String;
                .registers 2
                invoke-static {}, LH;->tag()Ljava/lang/String;
                move-result-object v0
                return-object v0
            .end method
        """ + EmuTestDex.staticMethod("tag()Ljava/lang/String;", 1, """
            const-string v0, "hidden"
            return-object v0
        """)),
        // A filter stream whose read() answers from its own static method instead of the inner stream.
        EmuTestDex.cls("LHS;", """
            .method public constructor <init>(Ljava/io/InputStream;)V
                .registers 2
                invoke-direct {p0, p1}, Ljava/io/FilterInputStream;-><init>(Ljava/io/InputStream;)V
                return-void
            .end method
            .method public read()I
                .registers 2
                invoke-static {}, LHS;->one()I
                move-result v0
                return v0
            .end method
        """ + EmuTestDex.staticMethod("one()I", 1, """
            const/16 v0, 42
            return v0
        """), superType = "Ljava/io/FilterInputStream;"),
    )

    private fun setup(): Pair<HiddenDex, Vm> {
        val appInfo = AppInfo(JadxDecompiler(JadxArgs()))
        val hidden = HiddenDex(
            app, EngineContext(app, limits, HostBoundary(), hooks.raw), hooks, limits, NOPLogger.NOP_LOGGER,
            { _, _ -> }, appInfo, VirtualFs(), { null }, false,
        )
        DexStreams(hidden.composite).register(hooks)
        hidden.feedDecrypted(hiddenBytes)
        return hidden to hidden.newEntryVm(null, false)
    }

    @Test
    fun aReflectiveCallOnAHiddenObjectRunsItsOverrideInTheCallingVm() {
        val (_, vm) = setup()
        assertEquals("hidden", vm.invoke(EmuTestDex.method(app, "LApp;", "go()Ljava/lang/String;")))
    }

    @Test
    fun aHostReadOfAHiddenStreamRunsInTheVmThatMadeIt() {
        val (hidden, vm) = setup()
        val obj = vm.invoke(EmuTestDex.method(app, "LApp;", "stream(Ljava/io/InputStream;)Ljava/io/InputStream;"), listOf(java.io.ByteArrayInputStream(ByteArray(0))))
        val stream = DexStreams(hidden.composite).DexInputStream(obj as DvmObject, vm)
        assertEquals(42, stream.read())
    }
}
