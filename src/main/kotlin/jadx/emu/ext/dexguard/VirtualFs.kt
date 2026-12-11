package jadx.emu.ext.dexguard

import jadx.plugins.emu.exec.DvmCtorHandle
import jadx.plugins.emu.exec.runtime.DvmObject
import java.io.ByteArrayOutputStream

/**
 * In-memory capture of files the app writes at runtime, so a loader that drops a decrypted dex to disk
 * and then loads it by path (DexClassLoader / DexFile) can be followed - HiddenDex resolves those paths
 * through [read].
 *
 * Why it works the way it does: jadx-emu models a host class like java.io.FileOutputStream as a
 * `UninitHost` at `<init>` and replaces it with a REAL host object afterwards (Interpreter does
 * `frame.replace(recv, hostExec.construct(...))`). So the receiver is a different object across
 * init -> write -> close, and the real stream would write actual files on the host. We therefore do NOT
 * track the receiver: every FileOutputStream call is intercepted at the invoke site and the real call is
 * replaced (so no host file I/O happens), while the path and bytes are tracked in a single "current
 * stream" slot keyed by order of operations (open -> write* -> close), which is how a decrypt-and-drop
 * loader uses the stream. Interleaved concurrent streams in one run are not distinguished.
 */
internal class VirtualFs {

    private val files = HashMap<String, ByteArray>()
    private var curPath: String? = null
    private var curBuf: ByteArrayOutputStream? = null
    private var lastFilePath: String? = null   // bridges File("path") -> FileOutputStream(file)

    /**
     * The file at [path]; else the one file with the same name, since an app may name its own file through another
     * path (a symlinked data dir, a relative path). Two files with that name are ambiguous and answer null.
     */
    fun read(path: String): ByteArray? {
        files[path]?.let { return it }
        val name = path.substringAfterLast('/')
        return files.entries.filter { it.key.substringAfterLast('/') == name }.singleOrNull()?.value
    }

    fun put(path: String, bytes: ByteArray) { files[path] = bytes }

    fun register(hooks: ExtHooks) {
        // The reflective Constructor.newInstance path never sees the direct-construction
        // before-hooks below (there is no invoke-direct instruction), so the write slot opens
        // here as well. The HiddenDex handler on the same descriptor declines for non-hidden
        // classes, so this composes with it in any order.
        hooks.add("Ljava/lang/reflect/Constructor;->newInstance([Ljava/lang/Object;)Ljava/lang/Object;") { call ->
            val h = call.receiver as? DvmCtorHandle ?: return@add
            // Constructor.newInstance has ONE parameter: the varargs array. The arguments live
            // inside it (the outer invoke's args are just that array - there is no target).
            val inner = (call.args.getOrNull(0) as? Array<*>)?.toList() ?: emptyList()
            when (h.owner) {
                "Ljava/io/FileOutputStream;" -> {
                    val path = when (h.params.firstOrNull()) {
                        "Ljava/lang/String;" -> inner.getOrNull(0) as? String
                        "Ljava/io/File;" -> pathOf(inner.getOrNull(0))
                        else -> null
                    } ?: "/data/data/app/files/out.bin"
                    open(path, inner.getOrNull(1) == true)
                    call.replace(DvmObject("Ljava/io/FileOutputStream;"))
                }
                "Ljava/io/File;" -> {
                    // As on ART: File(String), File(String parent, String child) and File(File parent, String child)
                    // name parent.getPath() + "/" + child. The File is a plain host value carrying that path
                    // (building one does no I/O); it stays opaque only when an argument is not known.
                    val path = when (h.params) {
                        listOf("Ljava/lang/String;") -> inner.getOrNull(0) as? String
                        listOf("Ljava/lang/String;", "Ljava/lang/String;") -> join(inner.getOrNull(0) as? String, inner.getOrNull(1))
                        listOf("Ljava/io/File;", "Ljava/lang/String;") ->
                            if (inner.getOrNull(0) == null) join(null, inner.getOrNull(1))
                            else (inner.getOrNull(0) as? java.io.File)?.let { join(it.path, inner.getOrNull(1)) }
                        else -> null
                    }
                    lastFilePath = path
                    call.replace(path?.let { java.io.File(it) } ?: DvmObject("Ljava/io/File;"))
                }
            }
        }
        // The reflective dismantle reaches these through the host dispatch's stub consult (the
        // direct path still goes through the before-hooks below): capture the bytes into the
        // virtual FS, never touch the host filesystem.
        hooks.registerMethod("Ljava/io/FileOutputStream;", "write") { _, a -> fosWrite(a) }
        hooks.registerMethod("Ljava/io/FileOutputStream;", "flush") { _, _ -> null }
        hooks.registerMethod("Ljava/io/FileOutputStream;", "close") { _, _ -> commit(); null }

        // Context.openFileOutput("name", mode) -> a stream bound to <filesDir>/name. The returned value is
        // never used as a real object (writes are intercepted below), so returning null is fine.
        for (cls in CONTEXT_CLASSES) hooks.registerMethod(cls, "openFileOutput") { _, a ->
            val append = (((a.getOrNull(1) as? Int) ?: 0) and 0x8000) != 0   // Context.MODE_APPEND
            (a.getOrNull(0) as? String)?.let { open("/data/data/app/files/$it", append) }
            DvmObject("Ljava/io/FileOutputStream;")   // non-null so `if (fos != null)` passes; writes are hooked
        }

        // Remember File("path") / File(parent,"child") so FileOutputStream(File) can resolve its path.
        hooks.add("Ljava/io/File;-><init>(Ljava/lang/String;)V") { call ->
            lastFilePath = call.args.getOrNull(0) as? String
        }
        hooks.add("Ljava/io/File;-><init>(Ljava/lang/String;Ljava/lang/String;)V") { call ->
            val parent = call.args.getOrNull(0) as? String
            val child = call.args.getOrNull(1) as? String
            lastFilePath = if (parent.isNullOrEmpty()) child else "$parent/$child"
        }

        // FileOutputStream constructors: open a capture slot and skip the real (host) construction.
        hooks.add("Ljava/io/FileOutputStream;-><init>(Ljava/lang/String;)V") { call ->
            (call.args.getOrNull(0) as? String)?.let { open(it, false) }; call.replace(null)
        }
        hooks.add("Ljava/io/FileOutputStream;-><init>(Ljava/lang/String;Z)V") { call ->
            (call.args.getOrNull(0) as? String)?.let { open(it, call.args.getOrNull(1) == true) }; call.replace(null)
        }
        hooks.add("Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V") { call ->
            open(pathOf(call.args.getOrNull(0)) ?: "/data/data/app/files/out.bin", false); call.replace(null)
        }
        hooks.add("Ljava/io/FileOutputStream;-><init>(Ljava/io/File;Z)V") { call ->
            open(pathOf(call.args.getOrNull(0)) ?: "/data/data/app/files/out.bin", call.args.getOrNull(1) == true); call.replace(null)
        }

        // write / flush / close: capture bytes, never touch the host filesystem.
        hooks.add("Ljava/io/FileOutputStream;->write([B)V") { call ->
            (call.args.getOrNull(0) as? ByteArray)?.let { curBuf?.write(it) }
            call.replace(null)
        }
        hooks.add("Ljava/io/FileOutputStream;->write([BII)V") { call ->
            val data = call.args.getOrNull(0) as? ByteArray
            if (data != null) {
                val off = call.args.getOrNull(1) as? Int ?: 0
                val len = call.args.getOrNull(2) as? Int ?: data.size
                runCatching { curBuf?.write(data, off, len) }
            }
            call.replace(null)
        }
        hooks.add("Ljava/io/FileOutputStream;->write(I)V") { call ->
            (call.args.getOrNull(0) as? Int)?.let { curBuf?.write(it) }
            call.replace(null)
        }
        hooks.add("Ljava/io/FileOutputStream;->flush()V") { call -> call.replace(null) }
        hooks.add("Ljava/io/FileOutputStream;->close()V") { call -> commit(); call.replace(null) }
    }

    /** The path a File argument names: its own path when it is a known File, else the last File built. */
    private fun pathOf(file: Any?): String? = (file as? java.io.File)?.path ?: lastFilePath

    /** java.io.File's join: a null or empty parent gives the child alone. */
    private fun join(parent: String?, child: Any?): String? {
        val c = child as? String ?: return null
        return if (parent.isNullOrEmpty()) c else "${parent.trimEnd('/')}/$c"
    }

    private fun open(path: String, append: Boolean) {
        commit()                    // flush any previous un-closed stream
        curPath = path
        curBuf = ByteArrayOutputStream().apply { if (append) files[path]?.let { write(it) } }
    }

    private fun commit() {
        val p = curPath; val b = curBuf
        if (p != null && b != null) files[p] = b.toByteArray()
        curPath = null; curBuf = null
    }

    /** The write variants ([B, [BII, I) unified for the stub handlers; returns null (void). */
    private fun fosWrite(a: List<Any?>): Any? {
        val data = a.getOrNull(0) as? ByteArray
        when {
            data != null -> {
                val off = a.getOrNull(1) as? Int ?: 0
                val len = a.getOrNull(2) as? Int ?: data.size
                runCatching { curBuf?.write(data, off, len) }
            }
            (a.getOrNull(0) as? Int) != null -> curBuf?.write(a.getOrNull(0) as Int)
        }
        return null
    }

    private companion object {
        val CONTEXT_CLASSES = listOf(
            "Landroid/content/Context;", "Landroid/content/ContextWrapper;", "Landroid/app/Application;",
            "Landroid/app/Activity;", "Landroid/view/ContextThemeWrapper;",
        )
    }
}
