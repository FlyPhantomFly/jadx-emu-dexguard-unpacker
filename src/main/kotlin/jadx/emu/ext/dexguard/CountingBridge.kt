package jadx.emu.ext.dexguard

import jadx.plugins.emu.exec.NativeBridge
import jadx.plugins.emu.exec.NotHandled
import jadx.plugins.emu.exec.runtime.UnknownVal

/**
 * Counts what the VMs send through a native bridge, so a run can show that a native method was dispatched and what
 * came back. The keys land in `telemetry.json` counters under `native.<label>.`: `calls`, `handled`, `unknown`
 * (the bridge could not perform the call), `notHandled` (the method is not on its list) and `threw`, plus
 * `call:<class>.<method>` per method. The call and its result pass through unchanged.
 */
internal class CountingBridge(private val delegate: NativeBridge, private val label: String) : NativeBridge {
    override fun call(className: String, methodName: String, signature: String, args: List<Any?>, receiver: Any?): Any? {
        Telemetry.count("native.$label.calls")
        Telemetry.count("native.$label.call:$className.$methodName")
        val r = try {
            delegate.call(className, methodName, signature, args, receiver)
        } catch (t: Throwable) {
            Telemetry.count("native.$label.threw")
            throw t
        }
        Telemetry.count(
            when {
                r === NotHandled -> "native.$label.notHandled"
                r is UnknownVal -> "native.$label.unknown"
                else -> "native.$label.handled"
            },
        )
        return r
    }
}
