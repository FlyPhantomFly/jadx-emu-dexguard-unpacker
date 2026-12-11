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
 * `loadClass` on the app's dex loader delegates to its boot parent first, as on ART: a framework class comes back
 * as that class, never as a null `Class`. A class the app's dexes define is answered from the composite, and a name
 * nothing defines throws ClassNotFoundException.
 */
class LoadClassDelegationTest {
    private val hooks = ExtHooks(Hooks())
    private val limits = ExecLimits(maxSteps = 200_000, maxMillis = 5_000, maxDepth = 32)

    private val app = EmuTestDex.assemble(
        EmuTestDex.cls("LApp;", EmuTestDex.staticMethod("viaLoadClass()I", 5, """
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
            check-cast v0, Ljava/lang/ClassLoader;
            const/4 v4, 0
            const-string v1, "App"
            invoke-virtual {v0, v1}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
            move-result-object v2
            const-class v3, LApp;
            if-ne v2, v3, :bad
            const-string v1, "java.lang.String"
            invoke-virtual {v0, v1}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
            move-result-object v2
            if-eqz v2, :bad
            const-class v3, Ljava/lang/String;
            if-ne v2, v3, :bad
            const/4 v4, 1
            :bad
            return v4
        """) + EmuTestDex.staticMethod("missingThrows()I", 4, """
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
            check-cast v0, Ljava/lang/ClassLoader;
            const/4 v3, 0
            :try_start
            const-string v1, "com/example/Absent${'$'}u"
            invoke-virtual {v0, v1}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
            move-result-object v2
            const/4 v3, 1
            if-nez v2, :end
            const/4 v3, 2
            :try_end
            .catch Ljava/lang/ClassNotFoundException; {:try_start .. :try_end} :caught
            :end
            return v3
            :caught
            move-exception v0
            invoke-virtual {v0}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;
            move-result-object v0
            const-string v1, "com/example/Absent${'$'}u"
            invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
            move-result v0
            const/4 v3, 4
            if-eqz v0, :wrongmsg
            const/4 v3, 3
            :wrongmsg
            return v3
        """) + EmuTestDex.staticMethod("reflectiveMissing()I", 6, """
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
            check-cast v0, Ljava/lang/ClassLoader;
            move-object v5, v0
            const-class v0, Ljava/lang/ClassLoader;
            const-string v1, "loadClass"
            const/4 v2, 1
            new-array v2, v2, [Ljava/lang/Class;
            const/4 v3, 0
            const-class v4, Ljava/lang/String;
            aput-object v4, v2, v3
            invoke-virtual {v0, v1, v2}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
            move-result-object v0
            const/4 v2, 1
            new-array v2, v2, [Ljava/lang/Object;
            const-string v4, "com.example.Absent"
            aput-object v4, v2, v3
            const/4 v3, 1
            :try_start
            invoke-virtual {v0, v5, v2}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
            const/4 v3, 2
            :try_end
            .catch Ljava/lang/reflect/InvocationTargetException; {:try_start .. :try_end} :caught
            return v3
            :caught
            move-exception v0
            invoke-virtual {v0}, Ljava/lang/reflect/InvocationTargetException;->getCause()Ljava/lang/Throwable;
            move-result-object v0
            instance-of v0, v0, Ljava/lang/ClassNotFoundException;
            const/4 v3, 4
            if-eqz v0, :notcnfe
            const/4 v3, 3
            :notcnfe
            return v3
        """)),
    )

    @Test
    fun aFrameworkClassComesFromTheBootParent() {
        val hidden = HiddenDex(
            app, EngineContext(app, limits, HostBoundary(), hooks.raw), hooks, limits, NOPLogger.NOP_LOGGER,
            { _, _ -> }, AppInfo(JadxDecompiler(JadxArgs())), VirtualFs(), { null }, false,
        )
        hidden.register()
        assertEquals(1, hidden.newEntryVm(null, false).invoke(EmuTestDex.method(app, "LApp;", "viaLoadClass()I")))
    }

    @Test
    fun aClassNoDexDefinesThrowsClassNotFound() {
        val hidden = HiddenDex(
            app, EngineContext(app, limits, HostBoundary(), hooks.raw), hooks, limits, NOPLogger.NOP_LOGGER,
            { _, _ -> }, AppInfo(JadxDecompiler(JadxArgs())), VirtualFs(), { null }, false,
        )
        hidden.register()
        // 3: ClassNotFoundException caught. 2: a null Class (the old answer). Anything else: no answer at all.
        assertEquals(3, hidden.newEntryVm(null, false).invoke(EmuTestDex.method(app, "LApp;", "missingThrows()I")))
    }

    @Test
    fun aReflectiveLoadClassWrapsClassNotFoundAsArtDoes() {
        val hidden = HiddenDex(
            app, EngineContext(app, limits, HostBoundary(), hooks.raw), hooks, limits, NOPLogger.NOP_LOGGER,
            { _, _ -> }, AppInfo(JadxDecompiler(JadxArgs())), VirtualFs(), { null }, false,
        )
        hidden.register()
        // 3: InvocationTargetException caught, its cause a ClassNotFoundException
        assertEquals(3, hidden.newEntryVm(null, false).invoke(EmuTestDex.method(app, "LApp;", "reflectiveMissing()I")))
    }
}
