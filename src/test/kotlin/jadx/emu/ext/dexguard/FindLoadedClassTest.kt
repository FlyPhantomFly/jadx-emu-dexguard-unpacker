package jadx.emu.ext.dexguard

import jadx.api.JadxArgs
import jadx.api.JadxDecompiler
import jadx.plugins.emu.api.Hooks
import jadx.plugins.emu.exec.EngineContext
import jadx.plugins.emu.exec.ExecLimits
import jadx.plugins.emu.exec.HostBoundary
import jadx.plugins.emu.exec.Vm
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.slf4j.helpers.NOPLogger

/**
 * `ClassLoader.findLoadedClass` on an app's own loader, as ART answers it: the loader's class table
 * holds only the classes the class linker resolved through it (`Class.forName(name, init, loader)`),
 * since a plain ClassLoader subclass cannot define classes on Android. A fresh loader answers null,
 * a class named through it is found, and a null name throws NullPointerException. FaceTec's loaders
 * branch on this result first in their `loadClass`.
 */
class FindLoadedClassTest {
    private val hooks = ExtHooks(Hooks())
    private val limits = ExecLimits(maxSteps = 200_000, maxMillis = 5_000, maxDepth = 32)

    private val app = EmuTestDex.assemble(
        EmuTestDex.cls("LLdr;", """
            .method public constructor <init>()V
                .registers 1
                invoke-direct {p0}, Ljava/lang/ClassLoader;-><init>()V
                return-void
            .end method
            .method public probe(Ljava/lang/String;)Ljava/lang/Class;
                .registers 3
                invoke-virtual {p0, p1}, Ljava/lang/ClassLoader;->findLoadedClass(Ljava/lang/String;)Ljava/lang/Class;
                move-result-object v0
                return-object v0
            .end method
        """, superType = "Ljava/lang/ClassLoader;"),
        EmuTestDex.cls("LApp;", EmuTestDex.staticMethod("fresh()I", 3, """
            new-instance v0, LLdr;
            invoke-direct {v0}, LLdr;-><init>()V
            const-string v1, "App"
            invoke-virtual {v0, v1}, LLdr;->probe(Ljava/lang/String;)Ljava/lang/Class;
            move-result-object v1
            if-nez v1, :found
            const/4 v2, 1
            return v2
            :found
            const/4 v2, 0
            return v2
        """) + EmuTestDex.staticMethod("afterForName()I", 4, """
            new-instance v0, LLdr;
            invoke-direct {v0}, LLdr;-><init>()V
            const-string v1, "App"
            const/4 v2, 0
            invoke-static {v1, v2, v0}, Ljava/lang/Class;->forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;
            invoke-virtual {v0, v1}, LLdr;->probe(Ljava/lang/String;)Ljava/lang/Class;
            move-result-object v1
            const-class v3, LApp;
            if-ne v1, v3, :other
            const/4 v2, 1
            return v2
            :other
            const/4 v2, 0
            return v2
        """) + EmuTestDex.staticMethod("nullName()I", 3, """
            new-instance v0, LLdr;
            invoke-direct {v0}, LLdr;-><init>()V
            const/4 v1, 0
            :try_start
            invoke-virtual {v0, v1}, LLdr;->probe(Ljava/lang/String;)Ljava/lang/Class;
            :try_end
            .catch Ljava/lang/NullPointerException; {:try_start .. :try_end} :npe
            const/4 v2, 0
            return v2
            :npe
            const/4 v2, 1
            return v2
        """) + EmuTestDex.staticMethod("viaDexLoader()I", 5, """
            const-class v0, Ljava/lang/Class;
            const-string v1, "getClassLoader"
            const/4 v2, 0
            new-array v2, v2, [Ljava/lang/Class;
            invoke-virtual {v0, v1, v2}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
            move-result-object v0
            const-class v1, LApp;
            const/4 v2, 0
            invoke-virtual {v0, v1, v2}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
            move-result-object v0
            const/4 v4, 0
            const-string v1, "App"
            invoke-virtual {v0, v1}, Ljava/lang/ClassLoader;->findLoadedClass(Ljava/lang/String;)Ljava/lang/Class;
            move-result-object v2
            const-class v3, LApp;
            if-ne v2, v3, :bad
            const-string v1, "java.lang.String"
            invoke-virtual {v0, v1}, Ljava/lang/ClassLoader;->findLoadedClass(Ljava/lang/String;)Ljava/lang/Class;
            move-result-object v2
            const-class v3, Ljava/lang/String;
            if-ne v2, v3, :bad
            const-string v1, "com.absent.Nope"
            invoke-virtual {v0, v1}, Ljava/lang/ClassLoader;->findLoadedClass(Ljava/lang/String;)Ljava/lang/Class;
            move-result-object v2
            if-nez v2, :bad
            const/4 v4, 1
            :bad
            return v4
        """)),
    )

    private fun vm(): Vm {
        val hidden = HiddenDex(
            app, EngineContext(app, limits, HostBoundary(), hooks.raw), hooks, limits, NOPLogger.NOP_LOGGER,
            { _, _ -> }, AppInfo(JadxDecompiler(JadxArgs())), VirtualFs(), { null }, false,
        )
        hidden.register()
        return hidden.newEntryVm(null, false)
    }

    @Test
    fun aFreshAppLoaderHasNoLoadedClass() {
        assertEquals(1, vm().invoke(EmuTestDex.method(app, "LApp;", "fresh()I")))
    }

    @Test
    fun aClassNamedThroughTheLoaderIsFound() {
        assertEquals(1, vm().invoke(EmuTestDex.method(app, "LApp;", "afterForName()I")))
    }

    @Test
    fun theAppsDexLoaderFindsItsDexClassesAndBootClassesOnly() {
        assertEquals(1, vm().invoke(EmuTestDex.method(app, "LApp;", "viaDexLoader()I")))
    }

    @Test
    fun aNullNameThrowsNullPointerException() {
        assertEquals(1, vm().invoke(EmuTestDex.method(app, "LApp;", "nullName()I")))
    }
}
