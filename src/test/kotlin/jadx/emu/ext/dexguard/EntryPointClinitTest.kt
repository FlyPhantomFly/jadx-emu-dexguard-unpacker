package jadx.emu.ext.dexguard

import jadx.plugins.emu.api.Hooks
import jadx.plugins.emu.exec.EngineContext
import jadx.plugins.emu.exec.ExecLimits
import jadx.plugins.emu.exec.HostBoundary
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicInteger

/**
 * A `<clinit>` sweep entry point is class initialization: ART runs an initializer at most once per
 * process and never calls it as a method. Invoking the body after the engine has initialized the
 * class runs the loader twice, and when the initializer could not finish, every static access in
 * that second body starts the initialization over (FaceTec 10.0.30 `ptc`, 10.1.320 `OnBackPressed...`).
 */
class EntryPointClinitTest {
    private val source = EmuTestDex.assemble(
        EmuTestDex.cls("LL;", """
            .field public static a:I
            .method static constructor <clinit>()V
                .registers 2
                invoke-static {}, Ljava/lang/System;->nanoTime()J
                const/4 v0, 7
                sput v0, LL;->a:I
                return-void
            .end method
        """),
    )

    @Test
    fun aClinitEntryPointRunsTheInitializerOnce() {
        val hooks = Hooks()
        val runs = AtomicInteger()
        hooks.hook("Ljava/lang/System;->nanoTime") { runs.incrementAndGet() }
        val limits = ExecLimits(maxSteps = 10_000, maxMillis = 5_000, maxDepth = 16)
        // The sweep's entry VM shape: an EngineContext VM (statics snapshots) shared by the run.
        val vm = EngineContext(source, limits, HostBoundary(), hooks).newVm(limits, androidEnvUnknown = false)
        vm.failClinitOnLimit = true
        val clinit = EmuTestDex.method(source, "LL;", "<clinit>()V")

        runEntryPoint(vm, clinit, emptyList())
        assertEquals(1, runs.get(), "the initializer runs once, not once to initialize and again as a method")
        assertEquals(7, vm.getStatic("LL;->a"))

        // A later candidate of the same run reaching the same class does not run it again.
        runEntryPoint(vm, clinit, emptyList())
        assertEquals(1, runs.get())
    }
}
