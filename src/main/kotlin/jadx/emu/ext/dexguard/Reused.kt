package jadx.emu.ext.dexguard

/**
 * One value shared by all callers until [reset]. The unpacker uses it to keep one VM for every
 * entry point in a run, so an initializer runs in one process instead of once per entry point.
 */
internal class Reused<T>(private val create: () -> T) {
    private var value: T? = null

    fun get(): T = value ?: create().also { value = it }

    fun reset() {
        value = null
    }
}
