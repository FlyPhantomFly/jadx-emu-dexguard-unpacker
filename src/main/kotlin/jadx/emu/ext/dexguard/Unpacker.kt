package jadx.emu.ext.dexguard

import jadx.plugins.emu.api.EmuExtensionContext
import jadx.plugins.emu.exec.ExecLimits
import jadx.plugins.emu.exec.Vm
import jadx.plugins.emu.exec.NativeBridge as EngineNativeBridge
import jadx.plugins.emu.exec.input.DexInputSource
import jadx.plugins.emu.exec.model.DexMethod
import jadx.plugins.emu.exec.runtime.DvmObject
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.Future

internal class Unpacker(
    private val ctx: EmuExtensionContext,
    private val hooks: ExtHooks,
    private val config: ExtensionConfig,
) {
    val limits = ExecLimits(maxSteps = config.maxSteps, maxMillis = config.maxMillis, maxDepth = config.maxDepth)

    private val outDir: Path by lazy { ctx.dataDir.resolve(inputHash()).also { Files.createDirectories(it) } }

    // Per-candidate wall-clock deadline for the sweep (0 = none). Checked between invokes/rounds so a
    // decrypt in flight is never cut mid-run; it only stops launching *more* work for that candidate.
    @Volatile private var deadlineMs: Long = 0L
    @Volatile private var cancelled = false   // set by the cancel action; checked in the run loops
    @Volatile private var limitHits = 0       // runs cut off by the maxMillis wall-clock limit this sweep

    // Sweep progress, published to the heartbeat thread so a long/quiet candidate still shows life.
    @Volatile private var hbIdx = 0
    @Volatile private var hbTotal = 0
    @Volatile private var hbCandidate = ""
    @Volatile private var hbCandidateStart = 0L

    // Runs are serialized: concurrent VMs share one Hooks registry and the recovered-dex state, so
    // overlapping clicks previously raced. One worker thread + a cancellable Future fixes it.
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "dexguard-unpacker").apply { isDaemon = true } }

    // One process per run: all entry points share this VM, so each initializer runs at most once.
    // It is reset by startRun(), and the stalled-initializer state is kept inside the VM.
    private val entryVm = Reused { newEntryVm() }
    @Volatile private var current: Future<*>? = null

    // Fingerprint of DexGuard's native "return to Java" routine in the APK's arm64 libraries.
    // Scanned at most once per session ([nativeRoutine]); results feed log, report and diagnosis.
    @Volatile private var nativeRoutineCache: List<NativeRoutineScan.Result>? = null

    // Multi-stage fixpoint bookkeeping: classes newly revealed by a load, and (class|shortId) already run.
    private val pending = LinkedHashSet<String>()
    private val visited = HashSet<String>()

    private lateinit var hidden: HiddenDex
    private lateinit var app: AppInfo
    private lateinit var profile: DeviceProfile
    private var crypto: CryptoCapture? = null
    private var decrypt: DecryptCapture? = null
    private var scheduler: SyncScheduler? = null
    private val runLoaded: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()
    private val runWritten = java.util.concurrent.atomic.AtomicInteger()
    private val runOnDisk = java.util.concurrent.atomic.AtomicInteger()
    private var nativeBridge: (() -> EngineNativeBridge?)? = null

    fun attach(hidden: HiddenDex, app: AppInfo, profile: DeviceProfile, crypto: CryptoCapture?, decrypt: DecryptCapture?, nativeBridge: () -> EngineNativeBridge?, scheduler: SyncScheduler? = null) {
        this.scheduler = scheduler
        this.hidden = hidden
        this.app = app
        this.profile = profile
        this.crypto = crypto
        this.decrypt = decrypt
        this.nativeBridge = nativeBridge
    }

    fun registerActions() {
        ctx.addCodeAction("DexGuard: unpack from this class", enabled = { !it.isMethod }) { target ->
            submit { unpackFromClass(target.rawClassName) }
        }
        ctx.addCodeAction("DexGuard: unpack from this method", enabled = { it.isMethod }) { target ->
            val rawClassName = target.rawClassName
            val shortId = target.shortId   // EmuTarget exposes the method short id directly
            submit { unpackFromMethod(rawClassName, shortId) }
        }
        ctx.addCodeAction("DexGuard: scan for loader classes", enabled = { true }) { _ ->
            submit { scan() }
        }
        ctx.addCodeAction("DexGuard: auto-sweep (scan + unpack top candidates)", enabled = { true }) { _ ->
            submit { sweep() }
        }
        ctx.addCodeAction("DexGuard: repackage APK with recovered dex", enabled = { true }) { _ ->
            submit { repackage() }
        }
        ctx.addCodeAction("DexGuard: cancel running unpack", enabled = { true }) { _ ->
            cancelled = true
            RunControl.cancelled = true
            current?.cancel(true)
            ctx.log.info("cancellation requested")
        }
    }

    private fun submit(body: () -> Unit) {
        current = worker.submit {
            try {
                body()
            } catch (e: InterruptedException) {
                ctx.log.info("unpack cancelled")
            } catch (e: Throwable) {
                ctx.log.warn("unpack failed: {}", e.toString())
            }
        }
    }

    fun onLoad(bytes: ByteArray, src: DexInputSource) {
        // Dump a header-repaired copy so dex2jar / baksmali accept the file even if DexGuard
        // left a stale checksum/signature.
        val repaired = DexBytes.repair(bytes)
        val sha = DexBytes.sha256(bytes)
        val name = "hidden-" + sha.substring(0, 12) + ".dex"
        val path = outDir.resolve(name)
        runLoaded.add(sha)
        val present = Files.exists(path)
        if (present) runOnDisk.incrementAndGet() else { Files.write(path, repaired); runWritten.incrementAndGet() }
        // Feed newly revealed classes into the fixpoint queue (these are hidden-dex classes).
        pending.addAll(src.allMethods().map { it.declClass }.distinct())
        ctx.log.info(
            "hidden dex {} ({} classDefs, {} classes) {} {}",
            name, DexBytes.classDefCount(bytes), src.allMethods().map { it.declClass }.distinct().size,
            if (present) "already present at" else "written to", path,
        )
    }

    /**
     * Scan the APK's arm64 libraries once for the DexGuard native "return to Java" routine
     * ([NativeRoutineScan]) and log what the fingerprint found. The results feed report.json and
     * diagnosis.txt; a hit says the native string/payload tier is present even when nothing was
     * recovered, and the reported addresses are where a native backend can hook the routine.
     */
    private fun nativeRoutine(): List<NativeRoutineScan.Result> {
        nativeRoutineCache?.let { return it }
        val results = InputApks.expand(ctx.jadx.args.inputFiles).firstOrNull { Repackager.isApk(it) }?.let { apk ->
            runCatching { NativeRoutineScan.scan(apk) }
                .onFailure { ctx.log.warn("return-to-java scan failed: {}", it.toString()) }
                .getOrDefault(emptyList())
        }.orEmpty()
        if (results.isEmpty()) {
            ctx.log.info("return-to-java scan: no DexGuard native routine fingerprint in the APK's arm64 libraries")
        } else {
            for (r in results) for (m in r.matches) {
                val vaddr = if (m.virtualAddress >= 0) "0x%08x".format(m.virtualAddress) else "?"
                ctx.log.info(
                    "return-to-java: DexGuard native routine found via fingerprint {} in {} at file offset 0x{} (vaddr {}, builds 0x{} in x{})",
                    m.pattern, r.lib, "%x".format(m.fileOffset), vaddr, "%08x".format(m.constant), m.register,
                )
            }
            Telemetry.event("nativeRoutine", "return-to-java fingerprint in " + results.joinToString(", ") { it.lib })
        }
        nativeRoutineCache = results
        return results
    }

    private fun unpackFromClass(rawClassName: String) {
        startRun()
        val desc = ctx.emu.descriptorOf(rawClassName)
        val ran = runEntryPoints(desc)
        if (!ran) {
            ctx.log.warn("{} has no static initializer or known entry point", rawClassName)
            return
        }
        fixpoint()
        finish(rawClassName)
    }

    private fun unpackFromMethod(rawClassName: String, shortId: String?) {
        startRun()
        val desc = ctx.emu.descriptorOf(rawClassName)
        val m = shortId?.let { ctx.emu.source.method(desc, it) }
        if (m != null) {
            Telemetry.event("entrypoint", "$desc#$shortId (selected)")
            val vm = entryVm.get()
            run(vm, m, defaultArgsFor(m))
        } else {
            ctx.log.info("could not resolve the selected method; running class entry points instead")
            runEntryPoints(desc)
        }
        fixpoint()
        finish(rawClassName)
    }

    /** Runs <clinit> plus the common runtime entry points DexGuard decrypts from. */
    private fun runEntryPoints(desc: String): Boolean {
        var any = false
        val vm = entryVm.get()
        for (shortId in ENTRY_POINTS) {
            if (cancelled || pastDeadline()) break
            val m = ctx.emu.source.method(desc, shortId) ?: continue
            any = true
            Telemetry.event("entrypoint", "$desc#$shortId")
            run(vm, m, defaultArgsFor(m))
        }
        return any
    }

    /**
     * After the seed class runs, drive the lifecycle entry points of any newly revealed hidden classes
     * (stage-2 Application / ContentProvider, etc.) until no new dex appears or the round cap is hit.
     * Bounded by a visited set and [ExtensionConfig.fixpointMaxRounds]; only lifecycle subclasses are
     * driven, so this doesn't blindly run every hidden <clinit>.
     */
    private fun fixpoint() {
        if (!config.fixpoint || !::hidden.isInitialized) return
        var round = 0
        while (pending.isNotEmpty() && round < config.fixpointMaxRounds) {
            if (cancelled || pastDeadline()) break
            round++
            val batch = pending.toList()
            pending.clear()
            var ran = 0
            for (desc in batch) {
                if (cancelled || pastDeadline()) break
                if (!isLifecycle(desc)) continue
                for (shortId in ENTRY_POINTS) {
                    if (cancelled || pastDeadline()) break
                    if (!visited.add("$desc|$shortId")) continue
                    val m = hidden.composite.method(desc, shortId) ?: continue
                    ran++
                    Telemetry.event("fixpoint", "round $round: $desc#$shortId")
                    hidden.invokeHidden(m, defaultArgsFor(m))
                }
            }
            if (ran == 0) break
        }
    }

    private fun isLifecycle(desc: String): Boolean {
        if (!::hidden.isInitialized) return false
        var cur: String? = desc
        var hops = 0
        while (cur != null && hops++ < 24) {
            if (cur in LIFECYCLE) return true
            cur = hidden.composite.classInfo(cur)?.superType
        }
        return false
    }

    private fun scan() {
        ctx.log.info("scanning for loader-like classes (mode={})...", config.scanMode)
        val hits = CandidateScanner(InputApks.expand(ctx.jadx.args.inputFiles), ctx.emu.source, config.scanMode, ctx.log).scan()
        nativeRoutine()   // include the native return-to-Java fingerprint in "scan" output too
        if (hits.isEmpty()) {
            logNoCandidates("scan")
            return
        }
        ctx.log.info("top DexGuard loader candidates:")
        hits.forEachIndexed { i, h -> ctx.log.info("  {}. {} (score {}) - {}", i + 1, pretty(h.cls), h.score, h.reasons.joinToString(", ")) }
    }

    private fun pretty(desc: String): String = desc.removePrefix("L").removeSuffix(";").replace('/', '.')

    /** No candidates can mean an empty emulator source - the common cause is an XAPK/App Bundle/split APK. */
    private fun logNoCandidates(label: String) {
        val empty = runCatching { ctx.emu.source.allMethods().isEmpty() }.getOrDefault(false)
        if (empty) {
            ctx.log.warn(
                "{}: emulator source is EMPTY (0 methods) - jadx-emu could not read the DEX. If this is an " +
                    "XAPK / App Bundle / split APK, extract it and open the base APK (the one with classes.dex) directly.",
                label,
            )
        } else {
            ctx.log.info("{}: no loader candidates found", label)
        }
    }

    private fun toDesc(s: String): String = if (s.startsWith("L") && s.endsWith(";")) s else "L" + s.replace('.', '/') + ";"

    /** One click: scan for loader candidates, then run entry points on the top-ranked ones. */
    private fun sweep() {
        startRun()
        ctx.log.info("auto-sweep: ranking loader candidates (mode={})...", config.scanMode)
        val hits = CandidateScanner(InputApks.expand(ctx.jadx.args.inputFiles), ctx.emu.source, config.scanMode, ctx.log).scan(limit = config.sweepTopN)
        // User-injected known loaders run first, then scanner hits. Descriptors, deduped, order preserved.
        val targets = LinkedHashSet<String>()
        config.sweepClasses.forEach { targets.add(toDesc(it)) }
        hits.forEach { targets.add(it.cls) }
        if (targets.isEmpty()) {
            logNoCandidates("auto-sweep")
            return
        }
        ctx.log.info("auto-sweep: trying {} target(s)", targets.size)
        if (config.captureDecrypt && config.captureDecryptMethods.isNotEmpty())
            ctx.log.info("auto-sweep: decrypt capture armed - string decryptors fire per-string, so this can take several minutes; progress is logged per candidate and every 20s while one runs")
        val budget = config.sweepBudgetMs
        hbTotal = targets.size
        // Heartbeat: a side thread that proves the sweep is alive during a long/quiet candidate.
        val heartbeat = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "dexguard-unpacker-hb").apply { isDaemon = true } }
        heartbeat.scheduleAtFixedRate({
            val cand = hbCandidate
            if (cand.isNotEmpty()) {
                val secs = (System.currentTimeMillis() - hbCandidateStart) / 1000
                if (secs >= 15L) ctx.log.info(
                    "auto-sweep [{}/{}] still working: {} ({}s, {} dex, {} decrypt captures so far)",
                    hbIdx, hbTotal, cand, secs, runLoaded.size, Telemetry.counterOf("decrypt.captured"),
                )
            }
        }, 20L, 20L, java.util.concurrent.TimeUnit.SECONDS)
        try {
            var idx = 0
            for (desc in targets) {
                idx++
                if (cancelled || Thread.currentThread().isInterrupted) {
                    ctx.log.info("auto-sweep: cancelled")
                    break
                }
                ctx.log.info("auto-sweep [{}/{}]: {}", idx, targets.size, pretty(desc))
                val cStart = System.currentTimeMillis()
                val cBefore = runLoaded.size
                hbIdx = idx; hbCandidate = pretty(desc); hbCandidateStart = cStart
                deadlineMs = if (budget > 0L) cStart + budget else 0L
                runCatching { runEntryPoints(desc) }
                    .onFailure { ctx.log.warn("auto-sweep: {} failed: {}", pretty(desc), it.toString()) }
                fixpoint()
                deadlineMs = 0L
                val elapsed = System.currentTimeMillis() - cStart
                val got = runLoaded.size - cBefore
                if (got > 0 || elapsed >= 2000) {
                    val capped = if (budget > 0L && elapsed >= budget) " (budget hit)" else ""
                    ctx.log.info("  -> {} new dex, {} ms{}", got, elapsed, capped)
                }
            }
        } finally {
            hbCandidate = ""
            heartbeat.shutdownNow()
        }
        finish("auto-sweep")
    }

    /** Run the sweep on the same worker thread the GUI actions use, and wait for it (headless auto-unpack entry
     *  point). Routing it through the worker keeps the pass and a concurrent GUI click from racing on the shared
     *  sweep state; waiting keeps the decompile pass synchronous, so headless runs still produce their outputs. */
    fun autoSweep() {
        val task = worker.submit { sweep() }
        current = task
        try {
            task.get()
        } catch (e: java.util.concurrent.ExecutionException) {
            throw e.cause ?: e
        }
    }

    private fun repackage() {
        val dexes = recoveredDexBytes()
        if (dexes.isEmpty()) {
            ctx.log.info("nothing to repackage yet - unpack a class first")
            return
        }
        val apk = InputApks.expand(ctx.jadx.args.inputFiles).firstOrNull { Repackager.isApk(it) }
        if (apk == null) {
            ctx.log.info("no input APK found to repackage into")
            return
        }
        val out = Repackager.repackage(apk, dexes, outDir)
        if (out != null) {
            ctx.log.info("wrote unsigned APK with recovered dex: {} (re-sign with: apksigner, then zipalign for Android 11+)", out)
        } else {
            ctx.log.warn("repackage failed (e.g. duplicate zip entries in the input APK) - not written")
        }
    }

    private fun startRun() {
        entryVm.reset()
        pending.clear()
        visited.clear()
        deadlineMs = 0L
        cancelled = false
        RunControl.cancelled = false
        limitHits = 0
        crypto?.reset()
        decrypt?.reset()
        Telemetry.reset()
        EngineDiagnostics.reset()
        runLoaded.clear(); runWritten.set(0); runOnDisk.set(0)
        if (::hidden.isInitialized) hidden.seenAgain.clear()
        scheduler?.reset()
        nativeRoutine()   // scans once and logs the fingerprint before work starts
    }

    private fun pastDeadline(): Boolean = deadlineMs > 0L && System.currentTimeMillis() > deadlineMs

    private fun finish(label: String) {
        val files = recoveredFiles()
        // This run's recovery: what it loaded (written now or already on disk) plus what it reached that an earlier
        // run of the session loaded (the session loads a dex once). Files left in outDir by earlier runs are not counted.
        val earlier = if (::hidden.isInitialized) hidden.seenAgain.count { it !in runLoaded } else 0
        val run = RunCounts(runLoaded.size, runWritten.get(), runOnDisk.get(), earlier)
        ctx.log.info(
            "{}: this run recovered {} hidden dex ({} loaded: {} written, {} already on disk; {} already loaded this session); {} hidden-*.dex file(s) in {}",
            label, run.recovered, run.loaded, run.written, run.onDisk, run.earlierThisSession, files.size, outDir,
        )
        if (run.earlierThisSession > 0 && run.loaded == 0) ctx.log.info("{}: every dex this run reached was already loaded this session; reopen the project to recover them from scratch", label)
        lastRun = run
        for (which in listOf("backend", "replay")) {
            val calls = Telemetry.counterOf("native.$which.calls")
            if (calls > 0) {
                ctx.log.info(
                    "{}: native {} dispatch: {} call(s), {} handled, {} unknown, {} not handled, {} threw", label, which, calls,
                    Telemetry.counterOf("native.$which.handled"), Telemetry.counterOf("native.$which.unknown"),
                    Telemetry.counterOf("native.$which.notHandled"), Telemetry.counterOf("native.$which.threw"),
                )
            }
        }
        if (limitHits > 0) ctx.log.warn("{}: {} run(s) hit the maxMillis time limit - results may be INCOMPLETE; re-run with a larger maxMillis", label, limitHits)
        writeReport(files, nativeRoutine())
        Telemetry.write(outDir.resolve("telemetry.json"))
        if (Telemetry.enabled) ctx.log.info("telemetry written to {}", outDir.resolve("telemetry.json"))
        crypto?.flush(outDir)
        decrypt?.flush(outDir)
        // Prescriptive diagnosis: on zero recovery say WHY and what to change, from the run's counters.
        val sourceEmpty = runCatching { ctx.emu.source.allMethods().isEmpty() }.getOrDefault(false)
        Diagnosis.report(ctx.log, outDir, run.recovered, sourceEmpty, limitHits, nativeRoutine())
        if (files.isNotEmpty()) offer(files)
    }

    private fun newEntryVm(): Vm {
        // The entry VM runs over the LIVE composite source, so a hidden dex loaded by one initializer
        // is visible to the next Class.forName/getMethod in the same run (10.1.320's kkSS wall).
        // Before attach (unit tests, early setup) fall back to the engine context's source.
        val vm = if (::hidden.isInitialized) {
            hidden.newEntryVm(nativeBridge?.invoke(), false)
        } else {
            // Same as engine.newVm(limits, hooks, androidEnvUnknown=false) but also wires the native bridge and this
            // extension's diagnostics (see EngineCompat). A null bridge keeps the validated, bridge-less behavior.
            EngineCompat.newVm(ctx.emu.engine, limits, nativeBridge?.invoke(), hooks.raw, false)
        }
        // One process: a limit-aborted initializer stays failed for this VM, its statics read as
        // Unknown, and the next entry point does not replay it.
        vm.failClinitOnLimit = true
        return vm
    }

    private fun run(vm: Vm, method: DexMethod, args: List<Any?>) {
        val t0 = System.nanoTime()
        runCatching { runEntryPoint(vm, method, args) }
            .onFailure { ctx.log.warn("{}#{}: failed: {}", method.declClass, method.ref.name, it.toString()) }
        // Vm.invoke never throws: a wall-clock deadline abort just yields UNKNOWN, so detect it explicitly.
        if (vm.deadlineExceeded()) noteLimitHit("${method.declClass}#${method.ref.name}", (System.nanoTime() - t0) / 1_000_000)
    }

    private fun noteLimitHit(what: String, ms: Long) {
        limitHits++
        ctx.log.warn(
            "{}: HIT the maxMillis={} ms limit after {} ms - the run was CUT OFF, so work after this point " +
                "(e.g. further hidden dex) was NOT produced. Fixes: set maxMillis=0 (no limit); and if this " +
                "loader spins on a time check (many getElapsedCpuTime/SystemClock reads), set clockAdvanceMs=1000 " +
                "to skip the wait - that is usually the real fix for a loader that hangs here.",
            what, limits.maxMillis, ms,
        )
        Telemetry.event("limit", "$what hit maxMillis=${limits.maxMillis} after ${ms}ms")
    }

    private fun offer(paths: List<Path>) {
        val gui = ctx.gui ?: run {
            ctx.log.info("add them to the jadx inputs to decompile the hidden classes: {}", paths.joinToString(" "))
            return
        }
        val current = ctx.jadx.args.inputFiles.map { it.toPath().toAbsolutePath() }.toSet()
        val missing = paths.filter { it.toAbsolutePath() !in current }
        if (missing.isEmpty()) return
        gui.uiRun {
            runCatching {
                gui.mainFrame.javaClass.getMethod("addFiles", List::class.java).invoke(gui.mainFrame, missing)
            }.onFailure { ctx.log.warn("cannot add unpacked dex files to the project: {}", it.toString()) }
        }
    }

    private fun writeReport(files: List<Path>, native: List<NativeRoutineScan.Result> = emptyList()) {
        runCatching {
            val env = if (::profile.isInitialized) profile else DeviceProfile()
            val pkg = if (::app.isInitialized) runCatching { app.packageName }.getOrNull() else null
            RunReport.write(outDir.resolve("report.json"), recoveredDexBytes(files), files, env, pkg, native, lastRun)
        }.onFailure { ctx.log.debug("could not write report.json: {}", it.toString()) }
    }

    @Volatile private var lastRun: RunCounts? = null

    /** The hidden-*.dex files in the output dir, from this run and earlier ones. */
    private fun recoveredFiles(): List<Path> = runCatching {
        Files.newDirectoryStream(outDir, "hidden-*.dex").use { ds -> ds.sortedBy { it.fileName.toString() } }
    }.getOrDefault(emptyList())

    private fun recoveredDexBytes(files: List<Path> = recoveredFiles()): List<ByteArray> =
        files.mapNotNull { runCatching { Files.readAllBytes(it) }.getOrNull() }.filter { DexBytes.isDex(it) }

    private fun contextStub(): DvmObject = DvmObject("Landroid/content/Context;")

    private fun defaultArgsFor(m: DexMethod): List<Any?> = m.ref.argTypes.map { t ->
        when (t) {
            "I", "S", "B", "C" -> 0
            "J" -> 0L
            "Z" -> false
            "F" -> 0f
            "D" -> 0.0
            "Landroid/content/Context;" -> contextStub()
            else -> null
        }
    }


    private fun inputHash(): String {
        val md = MessageDigest.getInstance("SHA-256")
        for (f in ctx.jadx.args.inputFiles.sortedBy { it.absolutePath }) {
            md.update(f.absolutePath.toByteArray())
            md.update(f.length().toString().toByteArray())
            md.update(f.lastModified().toString().toByteArray())
        }
        return md.digest().joinToString("") { "%02x".format(it) }.substring(0, 16)
    }

    private companion object {
        // Well-known runtime entry points; args are synthesized from each method's signature.
        val ENTRY_POINTS: List<String> = listOf(
            "<clinit>()V",
            "attachBaseContext(Landroid/content/Context;)V",
            "onCreate()V",
            "onCreate()Z",                                            // ContentProvider
            "attachInfo(Landroid/content/Context;Landroid/content/pm/ProviderInfo;)V",
        )

        // Lifecycle base classes whose subclasses the fixpoint will drive.
        val LIFECYCLE: Set<String> = setOf(
            "Landroid/app/Application;",
            "Landroid/content/ContextWrapper;",
            "Landroid/content/ContentProvider;",
            "Landroid/app/Activity;",
            "Landroid/app/Service;",
            "Landroid/content/BroadcastReceiver;",
        )
    }
}

/**
 * Runs one sweep entry point on [vm].
 *
 * `<clinit>` is class initialization, as on ART: the initializer runs at most once in the run's VM
 * and is never called again as a method. Invoking it would run the loader twice, and after an
 * initializer that could not finish, every static access in the second body would start the
 * initialization over (FaceTec 10.0.30 `ptc`, 10.1.320 `OnBackPressed...`).
 */
internal fun runEntryPoint(vm: Vm, method: DexMethod, args: List<Any?>): Any? {
    if (method.ref.name == "<clinit>") {
        vm.ensureClinit(method.declClass)
        return null
    }
    // Instance entry points (attachBaseContext/onCreate/attachInfo) need a non-null `this`.
    val receiver = if (method.isStatic) null else DvmObject(method.declClass)
    return vm.invoke(method, args, receiver)
}
