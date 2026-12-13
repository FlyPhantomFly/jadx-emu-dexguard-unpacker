package jadx.emu.ext.dexguard

import jadx.plugins.emu.exec.NativeBridge
import jadx.plugins.emu.exec.NotHandled
import jadx.plugins.emu.exec.runtime.UnknownVal
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test

/** A run can show that a native method was dispatched: the counting bridge records each call and its outcome and changes neither. */
class CountingBridgeTest {
    private val unknown = UnknownVal("I")
    private val inner = object : NativeBridge {
        override fun call(className: String, methodName: String, signature: String, args: List<Any?>, receiver: Any?): Any? = when (methodName) {
            "ok" -> 42
            "unk" -> unknown
            "no" -> NotHandled
            else -> throw IllegalStateException("boom")
        }
    }
    private val bridge = CountingBridge(inner, "backend")

    @BeforeEach fun fresh() { Telemetry.enabled = true; Telemetry.reset() }

    private fun n(key: String) = Telemetry.counterOf("native.backend.$key")

    @Test fun eachOutcomeIsCountedAndTheResultPassesThrough() {
        assertEquals(42, bridge.call("a/B", "ok", "(I)I", listOf(1)))
        assertEquals(42, bridge.call("a/B", "ok", "(I)I", listOf(2)))
        assertSame(unknown, bridge.call("a/B", "unk", "(I)I", listOf(1)))
        assertSame(NotHandled, bridge.call("a/B", "no", "(I)I", listOf(1)))
        assertEquals(4, n("calls"))
        assertEquals(2, n("handled"))
        assertEquals(1, n("unknown"))
        assertEquals(1, n("notHandled"))
        assertEquals(2, n("call:a/B.ok"))
    }

    @Test fun aThrowIsCountedAndRethrown() {
        assertThrows(IllegalStateException::class.java) { bridge.call("a/B", "bad", "()V", emptyList()) }
        assertEquals(1, n("threw"))
        assertEquals(1, n("calls"))
        assertEquals(0, n("handled"))
    }
}
