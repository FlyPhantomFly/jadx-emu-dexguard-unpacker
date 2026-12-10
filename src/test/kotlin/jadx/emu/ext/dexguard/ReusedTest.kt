package jadx.emu.ext.dexguard

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotSame
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Test

class ReusedTest {
    @Test
    fun oneValueUntilReset() {
        var created = 0
        val reused = Reused { created++; Any() }
        val first = reused.get()
        val second = reused.get()
        assertSame(first, second, "the entry points share the run's VM")
        assertEquals(1, created)
        reused.reset()
        val third = reused.get()
        assertNotSame(first, third, "a new run gets a new VM")
        assertEquals(2, created)
    }
}
