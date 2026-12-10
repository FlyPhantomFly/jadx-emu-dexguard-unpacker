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
 * The loader sizes its buffers from `Runtime` memory numbers. The engine's host policy denies
 * `Runtime.getRuntime()` (emu-unsafe), so before these stubs `freeMemory()`/`maxMemory()` were
 * called on an Unknown receiver and answered Unknown; the resulting Unknown ByteBuffer poisoned
 * the stream chain on 10.1.320 (`kkSS.a`). The numbers are analysis constants, not device state.
 */
class RuntimeMemoryStubTest {
    private val limits = ExecLimits(maxSteps = 100_000, maxMillis = 5_000, maxDepth = 16)

    private val source = EmuTestDex.assemble(
        EmuTestDex.cls("LMem;", EmuTestDex.staticMethod("free()J", 2, """
            invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;
            move-result-object v0
            invoke-virtual {v0}, Ljava/lang/Runtime;->freeMemory()J
            move-result-wide v0
            return-wide v0
        """) + EmuTestDex.staticMethod("max()J", 2, """
            invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;
            move-result-object v0
            invoke-virtual {v0}, Ljava/lang/Runtime;->maxMemory()J
            move-result-wide v0
            return-wide v0
        """)),
    )

    private fun vm(stubs: Boolean): jadx.plugins.emu.exec.Vm {
        val hooks = Hooks()
        if (stubs) {
            val app = AppInfo(JadxDecompiler(JadxArgs()))
            HostShims(app).register(ExtHooks(hooks))
        }
        return EngineContext(source, limits, HostBoundary(), hooks)
            .newVm(limits, androidEnvUnknown = false)
    }

    @Test
    fun freeAndMaxMemoryAreConcreteWithTheStubs() {
        assertEquals(64L * 1024 * 1024, vm(stubs = true).invoke(EmuTestDex.method(source, "LMem;", "free()J")))
        assertEquals(256L * 1024 * 1024, vm(stubs = true).invoke(EmuTestDex.method(source, "LMem;", "max()J")))
    }

    @Test
    fun withoutTheStubsTheDeniedRuntimeMakesThemUnknown() {
        // pre-fix behavior: getRuntime is denied, so freeMemory runs on an Unknown receiver
        assertInstanceOf(UnknownVal::class.java, vm(stubs = false).invoke(EmuTestDex.method(source, "LMem;", "free()J")))
    }
}
