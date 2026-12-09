package jadx.emu.ext.dexguard

import jadx.plugins.emu.exec.DvmMethodHandle
import jadx.plugins.emu.exec.runtime.DvmObject
import jadx.plugins.emu.exec.runtime.UNKNOWN

internal class AppContextStubs(private val app: AppInfo, private val profile: DeviceProfile, pkgOverride: String? = null) {

    // lazy: app.packageName reads the jadx root, which does not exist yet while the extension
    // initializes; the first dir/probe use happens during a run, when it does
    private val pkg: String by lazy { pkgOverride ?: app.packageName ?: "android" }

    private val context = DvmObject("Landroid/app/Application;")
    private val resources = DvmObject("Landroid/content/res/Resources;")
    // The dir getters answer the DEVICE paths (the loaders hash and probe them). The File
    // probes answer from the device-truth table below; nothing touches the host filesystem.
    private val dirs: Map<String, java.io.File> by lazy {
        val base = "/data/user/0/$pkg"
        mapOf(
            "getFilesDir" to java.io.File("$base/files"),
            "getCodeCacheDir" to java.io.File("$base/code_cache"),
            "getCacheDir" to java.io.File("$base/cache"),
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
        // The bundled emu-unsafe policy denies the File-probing family (the filesystem is a
        // RASP surface); the anti-tamper chain probes its own storage dirs. The stubs answer
        // the sandbox's truth (real writable dirs) without running the denied host code; the
        // engine serves these stubs for the reflective dismantle as well.
        for (m in FILE_PROBES) hooks.registerMethod("Ljava/io/File;", m) { recv, _ -> fileProbe(m, recv) }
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

    internal fun fileProbe(name: String, recv: Any?): Any? {
        val f = recv as? java.io.File
        val kind = f?.let { classify(it.path) } ?: Kind.NONE
        val exists = kind != Kind.NONE
        val writable = kind == Kind.APP
        // /data and its system subdirectories are 0711/0771: an app can traverse but not list
        val readable = kind == Kind.APP || kind == Kind.SYSTEM
        return when (name) {
            "exists" -> exists
            "canRead" -> readable
            "canWrite" -> writable
            "canExecute" -> exists && !writable   // stock binaries are executable; app data is not
            "isDirectory" -> exists
            "isFile", "isHidden" -> false
            "length", "lastModified" -> 0L
            "getAbsolutePath", "getCanonicalPath" -> f?.path ?: ""
            "getAbsoluteFile", "getCanonicalFile" -> f
            "getFreeSpace", "getUsableSpace" -> if (writable) 10_737_418_240L else 0L
            "getTotalSpace" -> if (exists) 53_687_091_200L else 0L
            "list" -> arrayOfNulls<String>(0)
            "listFiles" -> arrayOfNulls<Any?>(0)
            "listRoots" -> arrayOf(java.io.File("/"))
            "mkdir", "mkdirs", "createNewFile" -> writable
            "delete" -> writable
            else -> false   // renameTo/set*: nothing is changed on the host or in the model
        }
    }

    /** The device-truth table: which kinds of paths a stock, non-root install sees. */
    private enum class Kind { APP, SYSTEM, DATA, NONE }

    private fun classify(path: String): Kind {
        val p = path.trimEnd('/').ifEmpty { "/" }
        if (ROOT_PATHS.any { p == it || p.startsWith("$it/") }) return Kind.NONE
        if (APP_ROOTS.any { p == it || p.startsWith("$it/") }) return Kind.APP
        // /sbin is not on a stock modern device (system-as-root since Android 10)
        if (p == "/sbin" || p.startsWith("/sbin/")) return if (profile.sdkInt < 29) Kind.SYSTEM else Kind.NONE
        // stock trees: the path and everything under it exist; single nodes: only the path
        // itself (so another app's /data/data/<pkg> is NOT visible to this app)
        if (SYSTEM_TREES.any { p == it || p.startsWith("$it/") }) return Kind.SYSTEM
        if (p in DATA_NODES) return Kind.DATA
        return Kind.NONE
    }

    private val APP_ROOTS: List<String>
        get() = listOf(
            "/data/user/0/$pkg", "/data/data/$pkg",
            "/storage/emulated/0/Android/data/$pkg", "/sdcard/Android/data/$pkg",
            "/storage/emulated/0/Android/media/$pkg",
        )

    private companion object {
        /** Stock system trees: they exist (readable, not writable) with their descendants. */
        val SYSTEM_TREES = listOf(
            "/system", "/system/bin", "/system/lib", "/system/lib64", "/system/etc", "/system/app",
            "/system/priv-app", "/vendor", "/product", "/apex", "/etc", "/proc", "/sys", "/dev",
        )

        /** /data nodes: they exist, but an app cannot read/list them (0711/0771). */
        val DATA_NODES = setOf(
            "/data", "/data/app", "/data/local", "/data/local/tmp",
        )

        /** Stock single nodes: the path exists, but unrelated children under /data do not. */
        val SYSTEM_NODES = setOf(
            "/storage", "/storage/emulated", "/storage/emulated/0", "/sdcard", "/mnt", "/init.rc",
        )

        /** Root/superuser artifacts: a stock, non-root device does not have them. */
        val ROOT_PATHS = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sd/xbin/su",
            "/system/bin/failsafe/su", "/system/xbin/daemonsu", "/system/xbin/sugote",
            "/su/bin/su", "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su",
            "/system/app/Superuser.apk", "/system/app/SuperSU.apk", "/system/app/Magisk.apk",
            "/system/bin/magisk", "/system/xbin/magisk", "/magisk", "/.magisk",
            "/data/adb/magisk", "/data/adb/su", "/vendor/bin/su",
        )

        val APP_GETTERS = mapOf(
            "Landroid/app/ActivityThread;" to setOf("currentApplication", "currentActivityThread"),
            "Landroid/app/AppGlobals;" to setOf("getInitialApplication"),
        )
        val DIR_GETTERS = setOf("getFilesDir", "getCodeCacheDir", "getCacheDir")
        val FILE_PROBES = setOf(
            "exists", "isFile", "isDirectory", "isHidden", "canRead", "canWrite", "canExecute",
            "length", "lastModified", "getAbsolutePath", "getCanonicalPath", "getAbsoluteFile",
            "getCanonicalFile", "getFreeSpace", "getUsableSpace", "getTotalSpace", "list",
            "listFiles", "listRoots", "mkdir", "mkdirs", "createNewFile", "delete", "renameTo",
            "setLastModified", "setReadOnly", "setReadable", "setWritable", "setExecutable",
            "deleteOnExit",
        )
        val CONTEXT_CLASSES = listOf(
            "Landroid/content/Context;", "Landroid/content/ContextWrapper;", "Landroid/app/Application;",
            "Landroid/app/Activity;", "Landroid/view/ContextThemeWrapper;",
        )
    }
}
