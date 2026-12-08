package jadx.emu.ext.dexguard

import jadx.emu.ext.dexguard.EmuTestDex.cls
import jadx.emu.ext.dexguard.EmuTestDex.staticMethod
import jadx.plugins.emu.exec.model.DalvikInsn
import jadx.plugins.emu.exec.model.DexMethod
import jadx.api.JadxArgs
import jadx.api.JadxDecompiler
import jadx.plugins.emu.api.Hooks
import jadx.plugins.emu.exec.EngineContext
import jadx.plugins.emu.exec.ExecLimits
import jadx.plugins.emu.exec.HostBoundary
import jadx.plugins.emu.exec.Frame
import jadx.plugins.emu.exec.Vm
import jadx.plugins.emu.exec.runtime.UnknownVal
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.slf4j.helpers.NOPLogger

/**
 * E13 (2.3.1): the METHOD_INVOKE symbol path applies ART's access checks, and a DvmThrowable from
 * the hook rethrows into the emulated try/catch. The FaceTec pattern - getMethod with a one-element
 * Class[], invoke with the SAME null-encoding register for both the receiver and the varargs array,
 * inside try/catch - must take the catch (the arity IAE). On 2.3.0 the invoke ran anyway and
 * returned the method's real result.
 */
class ReflectAccessChecksHookTest {
    private val dec = cls("LDec;", staticMethod("d(I)Ljava/lang/String;", 1, """
        const-string v0, "one-arg"
        return-object v0
    """))

    private fun hiddenDex(base: jadx.plugins.emu.exec.MethodSource, hooks: ExtHooks, limits: ExecLimits): HiddenDex {
        val app = AppInfo(JadxDecompiler(JadxArgs()))
        val vfs = VirtualFs()
        return HiddenDex(base, EngineContext(base, limits, HostBoundary(), hooks.raw), hooks, limits, NOPLogger.NOP_LOGGER,
            { _, _ -> }, app, vfs, { null }, false)
    }

    /** Assembles the smali to a dex FILE and returns its bytes, so a test can feed it to the
     *  loader as a hidden dex (EmuTestDex.assemble loads it as a source instead). */
    private fun assembleBytes(vararg classes: String): ByteArray {
        val builder = com.android.tools.smali.dexlib2.writer.builder.DexBuilder(com.android.tools.smali.dexlib2.Opcodes.forApi(33))
        for (source in classes) {
            val lexer = com.android.tools.smali.smali.smaliFlexLexer(java.io.StringReader(source), 33)
            lexer.setSourceFile(java.io.File("test.smali"))
            val parser = com.android.tools.smali.smali.smaliParser(org.antlr.runtime.CommonTokenStream(lexer)).apply {
                setVerboseErrors(true); setAllowOdex(false); setApiLevel(33)
            }
            val result = parser.smali_file()
            val walker = com.android.tools.smali.smali.smaliTreeWalker(org.antlr.runtime.tree.CommonTreeNodeStream(result.tree).apply { tokenStream = parser.tokenStream })
            walker.setApiLevel(33); walker.setDexBuilder(builder); walker.smali_file()
        }
        val f = java.nio.file.Files.createTempFile("hidden", ".dex").toFile()
        builder.writeTo(com.android.tools.smali.dexlib2.writer.io.FileDataStore(f))
        return f.readBytes()
    }

    @Test
    fun faceTecPatternThrowsAndTheCatchTakesTheFallback() {
        // the reflective target lives in a HIDDEN dex: the engine's getMethod cannot resolve it
        // (symbol-only handle), and the hook's resolve over the composite can.
        val hiddenBytes = assembleBytes(cls("LDec2;", staticMethod("d(Ljava/lang/String;)Ljava/lang/String;", 2, """
        const-string v0, "one-arg"
        return-object v0
    """)))
        val app = cls("LApp;", staticMethod("go()Ljava/lang/String;", 6, """
        const-class v1, LDec2;
        const-string v2, "d"
        const/4 v3, 1
        new-array v3, v3, [Ljava/lang/Class;
        const-class v4, Ljava/lang/String;
        const/4 v5, 0
        aput-object v4, v3, v5
        invoke-virtual {v1, v2, v3}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
        move-result-object v1
        const/4 v3, 1
        new-array v3, v3, [Ljava/lang/Object;
        const/16 v4, 0x2a
        invoke-static {v4}, Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;
        move-result-object v4
        const/4 v5, 0
        aput-object v4, v3, v5
        const/4 v5, 0
        const/4 v4, 0
        :try_start_2e
        invoke-virtual {v1, v5, v5}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
        move-result-object v4
        check-cast v4, Ljava/lang/String;
        return-object v4
        :try_end_3e
        .catch Ljava/lang/Throwable; {:try_start_2e .. :try_end_3e} :catch_3e
        :catch_3e
        move-exception v4
        const-string v4, "caught"
        return-object v4
    """))
        val source = EmuTestDex.assemble(dec, app)
        val hooks = ExtHooks(Hooks())
        val hidden = hiddenDex(source, hooks, ExecLimits(200_000, 30_000L, 32))
        hidden.register()
        hidden.feedDecrypted(hiddenBytes)   // the composite now has LDec2;->d(I)
        val seen = mutableListOf<String>()
        val sink = jadx.plugins.emu.exec.DiagnosticSink { d -> seen.add(d.kind.name + " " + d.ref.declClass + "->" + d.ref.shortId + " " + d.detail) }
        val engine = EngineContext(source, ExecLimits(200_000, 30_000L, 32), HostBoundary(), hooks.raw)
        val stepHook = object : jadx.plugins.emu.exec.ExecHook {
            override fun onStep(method: DexMethod, insn: DalvikInsn, frame: Frame, pc: Int) {
                System.err.println("HOOKTEST-STEP " + method.ref.shortId + " @" + insn.offset.toString(16) + " " + insn.opcode)
            }
        }
        val vm: Vm = engine.newVm(engine.limits, hook = stepHook, androidEnvUnknown = false, diagnostics = listOf(sink))
        val r = vm.invoke(EmuTestDex.method(source, "LApp;", "go()Ljava/lang/String;"))
        seen.forEach { System.err.println("HOOKTEST-DIAG $it") }
        System.err.println("HOOKTEST r=$r hiddenLoaded=" + hidden.loadedCount + " compositeHasDec2=" + (hidden.composite.classInfo("LDec2;") != null))
        // drive the hook DIRECTLY with the same symbol-only handle shape
        val handle = jadx.plugins.emu.exec.DvmMethodHandle(null, null, jadx.plugins.emu.exec.model.MethodRef("LDec2;", "d", listOf("Ljava/lang/Integer;"), "Ljava/lang/Object;"))
        System.err.println("HOOKTEST-DIRECT begin; cands=" + hidden.composite.methodsByName("LDec2;", "d").map { it.ref.argTypes } + " hidden=" + hidden.isHidden("LDec2;"))
        val direct = runCatching {
            hooks.fire("Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
                jadx.emu.ext.dexguard.TestCalls.call("Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;", handle, listOf(0, 0)))
        }
        System.err.println("HOOKTEST-DIRECT threw=" + direct.exceptionOrNull()?.let { it::class.simpleName + ": " + it.message })
        assertEquals("caught", r)
    }
}
