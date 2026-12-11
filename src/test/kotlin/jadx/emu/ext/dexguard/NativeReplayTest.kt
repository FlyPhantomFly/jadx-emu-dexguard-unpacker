package jadx.emu.ext.dexguard

import jadx.plugins.emu.api.EmuExtensionContext
import jadx.plugins.emu.exec.DvmMethodHandle
import jadx.plugins.emu.exec.model.MethodRef
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.slf4j.LoggerFactory
import java.lang.reflect.Proxy
import java.nio.file.Files
import java.nio.file.Path

/** native-replay.properties applies under the default nativeBackend=none, for direct and reflective calls. */
class NativeReplayTest {
    @TempDir lateinit var dir: Path

    private fun ctx(): EmuExtensionContext {
        val log = LoggerFactory.getLogger("replay-test")
        return Proxy.newProxyInstance(javaClass.classLoader, arrayOf(EmuExtensionContext::class.java)) { _, m, _ ->
            when (m.name) { "getDataDir" -> dir; "getLog" -> log; else -> throw UnsupportedOperationException(m.name) }
        } as EmuExtensionContext
    }

    private fun replay(): NativeBridge {
        Files.writeString(dir.resolve("native-replay.properties"), "Lcom/foo/Bar;->decrypt=1234\n")
        return NativeBridge(ctx()).also { it.load() }
    }

    @Test fun theReplayAnswersDirectNativeCallsUnderNone() {
        val config = ExtensionConfig.load(dir, LoggerFactory.getLogger("replay-test"))
        assertEquals("none", config.nativeBackend.lowercase())
        val bridge = DexGuardExtension().resolveNativeBridge(ctx(), config, replay())
        assertNotNull(bridge)
        assertEquals(1234, bridge!!.call("com/foo/Bar", "decrypt", "()I", emptyList(), null))
    }

    @Test fun noMappingsMeansNoBridge() {
        val config = ExtensionConfig.load(dir, LoggerFactory.getLogger("replay-test"))
        assertNull(DexGuardExtension().resolveNativeBridge(ctx(), config, NativeBridge(ctx()).also { it.load() }))
    }

    @Test fun theReplayAnswersAReflectiveCallOfAListedSymbol() {
        val hooks = ExtHooks(jadx.plugins.emu.api.Hooks())
        replay().register(hooks)
        val handle = DvmMethodHandle(null, null, MethodRef("Lcom/foo/Bar;", "decrypt", emptyList(), "I"))
        val call = TestCalls.call(HostShims.METHOD_INVOKE, handle, listOf(null, arrayOf<Any?>()))
        hooks.fire(HostShims.METHOD_INVOKE, call)
        assertEquals(1234, call.result)
    }
}
