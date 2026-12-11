package jadx.emu.ext.dexguard

import jadx.api.JadxArgs
import jadx.api.JadxDecompiler
import jadx.emu.ext.dexguard.EmuTestDex.cls
import jadx.emu.ext.dexguard.EmuTestDex.staticMethod
import jadx.plugins.emu.api.Hooks
import jadx.plugins.emu.exec.DvmMethodHandle
import jadx.plugins.emu.exec.EngineContext
import jadx.plugins.emu.exec.ExecLimits
import jadx.plugins.emu.exec.HostBoundary
import jadx.plugins.emu.exec.model.MethodRef
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Test
import org.slf4j.helpers.NOPLogger

/**
 * A dex path is split on ':' and used as is, as ART's DexPathList does: a file name may end in spaces
 * or other invisible characters, and trimming it names a different file. FaceTec 10.0.30 writes its
 * payloads to `code_cache/.` followed by spaces and zero-width spaces.
 */
class DexPathSpecTest {
    private val limits = ExecLimits(200_000, 30_000L, 32)
    private val op = "Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;"

    private fun loadDexFrom(name: String, spec: String): HiddenDex {
        val hooks = ExtHooks(Hooks())
        val vfs = VirtualFs()
        val base = EmuTestDex.assemble(cls("LBase;", staticMethod("x()V", 1, "return-void")))
        val hidden = HiddenDex(base, EngineContext(base, limits, HostBoundary(), hooks.raw), hooks, limits,
            NOPLogger.NOP_LOGGER, { _, _ -> }, AppInfo(JadxDecompiler(JadxArgs())), vfs, { null }, false)
        hidden.register()
        vfs.put(name, EmuTestDex.bytes(cls("LHid;", staticMethod("y()I", 1, """
            const/4 v0, 7
            return v0
        """))))
        val load = DvmMethodHandle(null, null,
            MethodRef("Ldalvik/system/DexFile;", "loadDex", listOf("Ljava/lang/String;", "Ljava/lang/String;", "I"), "Ljava/lang/Object;"))
        hooks.fire(op, TestCalls.call(op, load, listOf(null, arrayOf<Any?>(spec, null, 0))))
        return hidden
    }

    @Test
    fun aFileNameEndingInSpacesIsLoadedFromThatName() {
        val name = "/data/user/0/com.example.app/code_cache/.   "
        val hidden = loadDexFrom(name, name)
        assertEquals(1, hidden.loadedCount)
        assertNotNull(hidden.composite.classInfo("LHid;"))
    }

    @Test
    fun aFileNameWithZeroWidthSpacesIsLoadedFromThatName() {
        val name = "/data/user/0/com.example.app/code_cache/. ​ "
        assertEquals(1, loadDexFrom(name, name).loadedCount)
    }

    @Test
    fun emptyElementsOfASpecAreSkipped() {
        val name = "/data/user/0/com.example.app/code_cache/a.dex"
        assertEquals(1, loadDexFrom(name, "::$name:").loadedCount)
    }
}
