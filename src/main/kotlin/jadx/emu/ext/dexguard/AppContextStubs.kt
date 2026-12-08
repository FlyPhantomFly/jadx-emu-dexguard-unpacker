package jadx.emu.ext.dexguard

import jadx.plugins.emu.exec.DvmMethodHandle
import jadx.plugins.emu.exec.runtime.DvmObject
import jadx.plugins.emu.exec.runtime.UNKNOWN

internal class AppContextStubs(private val app: AppInfo, private val profile: DeviceProfile) {

    private val context = DvmObject("Landroid/app/Application;")
    private val resources = DvmObject("Landroid/content/res/Resources;")
    // The anti-tamper paths hash the app's storage dirs AND call the File's own methods on
    // them (canWrite and friends); the stubs return real (host) java.io.File objects in a
    // writable temp tree so that dispatch answers natively, the way a fresh-install sandbox's
    // writable dirs would.
    private val dirs: Map<String, java.io.File> by lazy {
        val root = java.nio.file.Files.createTempDirectory("jadx-emu-dexguard")
        mapOf(
            "getFilesDir" to java.io.File(root.toFile(), "files").apply { mkdirs() },
            "getCodeCacheDir" to java.io.File(root.toFile(), "code_cache").apply { mkdirs() },
            "getCacheDir" to java.io.File(root.toFile(), "cache").apply { mkdirs() },
        )
    }
    private val appInfo by lazy {
        DvmObject("Landroid/content/pm/ApplicationInfo;").apply {
            fields["Landroid/content/pm/ApplicationInfo;.targetSdkVersion"] = profile.targetSdk
            fields["Landroid/content/pm/ApplicationInfo;.minSdkVersion"] = profile.minSdk
            fields["Landroid/content/pm/ApplicationInfo;.packageName"] = app.packageName
            // FLAG_DEBUGGABLE (0x2) cleared by default so RASP sees a non-debuggable app.
            fields["Landroid/content/pm/ApplicationInfo;.flags"] = if (profile.debuggable) 0x2 else 0
        }
    }

    fun register(hooks: ExtHooks) {
        hooks.add(HostShims.METHOD_INVOKE) { call ->
            val symbol = (call.receiver as? DvmMethodHandle)?.symbol ?: return@add
            when {
                symbol.name in APP_GETTERS[symbol.declClass].orEmpty() -> call.replace(context)
                // E14 bisect: the ptc anti-tamper wall fed on these three returning Unknown
                symbol.declClass == "Landroid/app/Application;" && symbol.name in DIR_GETTERS ->
                    call.replace(dirValue(symbol.name))
            }
        }
        for (cls in CONTEXT_CLASSES) {
            hooks.registerMethod(cls, "getApplicationContext") { _, _ -> context }
            hooks.registerMethod(cls, "getBaseContext") { _, _ -> context }
            hooks.registerMethod(cls, "getResources") { _, _ -> resources }
            hooks.registerMethod(cls, "getPackageName") { _, _ -> app.packageName ?: UNKNOWN }
            hooks.registerMethod(cls, "getApplicationInfo") { _, _ -> appInfo }
            hooks.registerMethod(cls, "getString") { _, a -> resourceString(a) }
            hooks.registerMethod(cls, "getText") { _, a -> resourceString(a) }
        }
        hooks.registerMethod("Landroid/content/res/Resources;", "getString") { _, a -> resourceString(a) }
        hooks.registerMethod("Landroid/content/res/Resources;", "getText") { _, a -> resourceString(a) }
    }

    private fun resourceString(a: List<Any?>): Any? {
        val id = a.getOrNull(0) as? Int ?: return UNKNOWN
        return app.string(id) ?: UNKNOWN
    }

    private fun dirValue(name: String): Any? = dirs[name]

    private companion object {
        val APP_GETTERS = mapOf(
            "Landroid/app/ActivityThread;" to setOf("currentApplication", "currentActivityThread"),
            "Landroid/app/AppGlobals;" to setOf("getInitialApplication"),
        )
        val DIR_GETTERS = setOf("getFilesDir", "getCodeCacheDir", "getCacheDir")
        val CONTEXT_CLASSES = listOf(
            "Landroid/content/Context;", "Landroid/content/ContextWrapper;", "Landroid/app/Application;",
            "Landroid/app/Activity;", "Landroid/view/ContextThemeWrapper;",
        )
    }
}
