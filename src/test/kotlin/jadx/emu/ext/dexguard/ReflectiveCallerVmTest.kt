package jadx.emu.ext.dexguard

import jadx.api.JadxArgs
import jadx.api.JadxDecompiler
import jadx.plugins.emu.api.Hooks
import jadx.plugins.emu.exec.EngineContext
import jadx.plugins.emu.exec.ExecLimits
import jadx.plugins.emu.exec.HostBoundary
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.slf4j.helpers.NOPLogger

/** A reflective call into a hidden class runs in the caller's VM, as on a device, so it sees the statics the caller set. */
class ReflectiveCallerVmTest {
    private val hooks = ExtHooks(Hooks())
    private val limits = ExecLimits(maxSteps = 200_000, maxMillis = 5_000, maxDepth = 32)

    private val hiddenDex = EmuTestDex.assembleFile(EmuTestDex.cls("LH;", """
        .field public static s:I
        """ + EmuTestDex.staticMethod("get()I", 1, """
            sget v0, LH;->s:I
            return v0
        """)))

    private val app = EmuTestDex.assemble(EmuTestDex.cls("LApp;", EmuTestDex.staticMethod("viaField()Ljava/lang/Object;", 3, """
            const/4 v0, 7
            sput v0, LH;->s:I
            const-class v1, LH;
            const-string v2, "s"
            invoke-virtual {v1, v2}, Ljava/lang/Class;->getDeclaredField(Ljava/lang/String;)Ljava/lang/reflect/Field;
            move-result-object v1
            const/4 v2, 0
            invoke-virtual {v1, v2}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;
            move-result-object v0
            return-object v0
        """) + EmuTestDex.staticMethod("viaMethod()Ljava/lang/Object;", 3, """
            const/4 v0, 7
            sput v0, LH;->s:I
            const-class v1, LH;
            const-string v2, "get"
            const/4 v0, 0
            new-array v0, v0, [Ljava/lang/Class;
            invoke-virtual {v1, v2, v0}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
            move-result-object v1
            const/4 v2, 0
            const/4 v0, 0
            new-array v0, v0, [Ljava/lang/Object;
            invoke-virtual {v1, v2, v0}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
            move-result-object v0
            return-object v0
        """)))

    private fun run(id: String): Any? {
        val hidden = HiddenDex(
            app, EngineContext(app, limits, HostBoundary(), hooks.raw), hooks, limits, NOPLogger.NOP_LOGGER,
            { _, _ -> }, AppInfo(JadxDecompiler(JadxArgs())), VirtualFs(), { null }, false,
        )
        hidden.register()
        hidden.feedDecrypted(hiddenDex.readBytes())
        return hidden.newEntryVm(null, false).invoke(EmuTestDex.method(app, "LApp;", id))
    }

    @Test fun aReflectiveFieldReadSeesTheCallersStatics() = assertEquals(7, run("viaField()Ljava/lang/Object;"))

    @Test fun aReflectiveInvokeSeesTheCallersStatics() = assertEquals(7, run("viaMethod()Ljava/lang/Object;"))
}
