package jadx.emu.ext.dexguard

import jadx.api.JadxArgs
import jadx.api.JadxDecompiler
import jadx.plugins.emu.api.Hooks
import jadx.plugins.emu.exec.DvmCtorHandle
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test
import java.io.File

/**
 * A File built through `Constructor.newInstance` keeps its path, as on ART: `new File(parent, child)`
 * is `parent.getPath() + "/" + child`, `getAbsolutePath()` returns it, and a FileOutputStream opened
 * on that File writes to that path. FaceTec 10.0.30's loader initializers build
 * `new File(codeCacheDir, ".<name>")` reflectively, write a decrypted dex to it, and pass
 * `getAbsolutePath()` to `DexFile.loadDex`.
 */
class ReflectiveFilePathTest {
    private val op = "Ljava/lang/reflect/Constructor;->newInstance([Ljava/lang/Object;)Ljava/lang/Object;"
    private val dir = File("/data/user/0/com.example.app/code_cache")

    private fun newInstance(hooks: ExtHooks, owner: String, params: List<String>, vararg args: Any?): Any? {
        val call = TestCalls.call(op, DvmCtorHandle(owner, params), listOf(arrayOf(*args)))
        hooks.fire(op, call)
        return call.result
    }

    @Test
    fun fileFromParentAndChildKeepsItsPath() {
        val hooks = ExtHooks(Hooks())
        VirtualFs().register(hooks)
        AppContextStubs(AppInfo(JadxDecompiler(JadxArgs())), DeviceProfile(), "com.example.app").register(hooks)
        val first = newInstance(hooks, "Ljava/io/File;", listOf("Ljava/io/File;", "Ljava/lang/String;"), dir, ".a")
        val second = newInstance(hooks, "Ljava/io/File;", listOf("Ljava/io/File;", "Ljava/lang/String;"), dir, ".b")
        val stubs = AppContextStubs(AppInfo(JadxDecompiler(JadxArgs())), DeviceProfile(), "com.example.app")
        assertEquals("$dir/.a", stubs.fileProbe("getAbsolutePath", first))
        assertEquals("$dir/.b", stubs.fileProbe("getAbsolutePath", second), "the second File must not chain onto the first")
        assertEquals("/x/y", stubs.fileProbe("getAbsolutePath", newInstance(hooks, "Ljava/io/File;", listOf("Ljava/lang/String;"), "/x/y")))
    }

    @Test
    fun aStreamOnAReflectiveFileWritesToThatFilesPath() {
        val hooks = ExtHooks(Hooks())
        val vfs = VirtualFs().also { it.register(hooks) }
        val a = newInstance(hooks, "Ljava/io/File;", listOf("Ljava/io/File;", "Ljava/lang/String;"), dir, ".a")
        newInstance(hooks, "Ljava/io/File;", listOf("Ljava/io/File;", "Ljava/lang/String;"), dir, ".b")
        // the stream is opened on the FIRST File after a second one was built
        newInstance(hooks, "Ljava/io/FileOutputStream;", listOf("Ljava/io/File;"), a)
        val w = TestCalls.call("Ljava/io/FileOutputStream;->write([B)V", null, listOf(byteArrayOf(9, 8)))
        hooks.fire("Ljava/io/FileOutputStream;->write([B)V", w)
        hooks.fire("Ljava/io/FileOutputStream;->close()V", TestCalls.call("Ljava/io/FileOutputStream;->close()V", null, emptyList()))
        assertArrayEquals(byteArrayOf(9, 8), vfs.read("$dir/.a"))
        assertEquals(null, vfs.read("$dir/.b"))
        assertFalse(File("$dir/.a").exists(), "no real file may be created")
    }
}
