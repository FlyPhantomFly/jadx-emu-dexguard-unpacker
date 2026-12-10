package jadx.emu.ext.dexguard

import jadx.api.JadxArgs
import jadx.api.JadxDecompiler
import jadx.plugins.emu.api.Hooks
import jadx.plugins.emu.exec.EngineContext
import jadx.plugins.emu.exec.ExecLimits
import jadx.plugins.emu.exec.HostBoundary
import jadx.plugins.emu.exec.runtime.UnknownVal
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Test
import org.slf4j.helpers.NOPLogger

/**
 * The sweep's entry VM must see hidden dexes loaded during the same run (10.1.320's `kkSS` wall):
 * `kl.<clinit>` decrypts a dex, loads it, then resolves a class from it by name. A VM over the
 * engine's app-only source fabricates a symbol-only handle and every later call on it is Unknown;
 * a VM over the live composite finds the real dex method. A device resolves the class through its
 * loader, so the composite VM is the faithful one.
 */
class EntryVmSourceTest {
    private val hooks = ExtHooks(Hooks())
    private val limits = ExecLimits(maxSteps = 200_000, maxMillis = 5_000, maxDepth = 32)

    private val app = EmuTestDex.assemble(
        EmuTestDex.cls("LApp;", EmuTestDex.staticMethod("go()I", 4, """
            const-class v1, LH;
            const-string v2, "m"
            const/4 v3, 0
            new-array v3, v3, [Ljava/lang/Class;
            invoke-virtual {v1, v2, v3}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
            move-result-object v1
            const/4 v2, 0
            const/4 v3, 0
            invoke-virtual {v1, v2, v3}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
            move-result-object v1
            check-cast v1, Ljava/lang/Integer;
            invoke-virtual {v1}, Ljava/lang/Integer;->intValue()I
            move-result v0
            return v0
        """)),
    )

    private val hiddenBytes = EmuTestDex.bytes(
        EmuTestDex.cls("LH;", EmuTestDex.staticMethod("m()I", 1, """
            const/4 v0, 7
            return v0
        """)),
    )

    private fun hiddenDex(base: jadx.plugins.emu.exec.MethodSource): HiddenDex {
        val appInfo = AppInfo(JadxDecompiler(JadxArgs()))
        return HiddenDex(
            base, EngineContext(base, limits, HostBoundary(), hooks.raw), hooks, limits, NOPLogger.NOP_LOGGER,
            { _, _ -> }, appInfo, VirtualFs(), { null }, false,
        )
    }

    @Test
    fun entryVmResolvesAHiddenClassLoadedDuringTheRun() {
        val hidden = hiddenDex(app)
        hidden.feedDecrypted(hiddenBytes)
        val vm = hidden.newEntryVm(null, false)
        assertEquals(7, vm.invoke(EmuTestDex.method(app, "LApp;", "go()I")))
    }

    @Test
    fun appOnlyVmCannotResolveIt() {
        // The pre-fix source: the same run without the hidden layer answers Unknown (the symbol
        // handle the engine fabricates for a class its source does not know).
        val hidden = hiddenDex(app)
        hidden.feedDecrypted(hiddenBytes)
        val vm = EngineContext(app, limits, HostBoundary(), hooks.raw).newVm(limits, androidEnvUnknown = false)
        assertInstanceOf(UnknownVal::class.java, vm.invoke(EmuTestDex.method(app, "LApp;", "go()I")))
    }
}
