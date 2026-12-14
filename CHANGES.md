# Changes

## 2.4.4

- The native backend finds a bundle's split for the ABI. The split is named with underscores (`split_config.arm64_v8a.apk`) and the ABI setting with a hyphen (`arm64-v8a`), so the lookup never matched and the backend opened the base apk, which has no libraries. `InputApksTest`.

## 2.4.3

- A bundle (`.apks`, `.xapk`, `.apkm`) works as an input. The candidate scan, manifest, resources, signing certificates, repackaging and native libraries read the outer zip, which has no manifest or dex, so a bundle recovered nothing that its extracted base apk recovers. The bundle's apks are extracted once into the data directory, base first, and those are read instead; the native backend takes the bundle's split for the ABI. Requires the engine reading bundles. `InputApksTest`.

## 2.4.2

- A run shows whether a native method was dispatched. The native bridge, or the replay mappings, is wrapped in a counter that records every call and its outcome as `native.backend.*` and `native.replay.*` in `telemetry.json`, and the run summary logs the totals. Before, nothing counted native dispatches, so a run could not show that arming the backend had any effect. The call and its result pass through unchanged. `CountingBridgeTest`.

## 2.4.1

- A reflective call into a hidden class (`Method.invoke`, `Constructor.newInstance`, a static `Field.get`) runs in the calling VM when that VM can see the class, as on a device. Before, it ran in a separate VM, so a static the caller had just set read as its default value there. The fixpoint's top-level calls, which have no caller, keep the separate VM. `ReflectiveCallerVmTest`.

## 2.4.0

- `native-replay.properties` works under the default `nativeBackend=none`: its mappings answer direct native calls, and reflective `Method.invoke` of a listed symbol now reaches them too (that hook was never registered). The comments describe the shipped jadx-emu-native-unidbg backend.
- An APK signed only with v2 or v3 gives its real signer certificate, read from the APK Signing Block (v3.1, v3, then v2, as Android prefers, then v1). With no certificate at all the placeholder is used, and a WARN and the diagnosis say so.
- A stand-in loader's `loadClass` answers as ART's parent-first delegation does: a `java.` or `javax.` class comes back as that class, a class of the app's dexes from the composite, another boot class path name is left to the engine, and a name no dex defines throws `ClassNotFoundException` (wrapped in `InvocationTargetException`, with that cause, when called through `Method.invoke`) instead of returning a null `Class`.
- The device's API level is the device's: the Pixel 6 profile runs Android 13 (API 33) whatever the app targets, raised only to what minSdk requires, and the fingerprint's release and `Build.VERSION.RELEASE` follow it (names up to API 36). `Process.myPid`, `myTid` and `myUid` come from the profile.
- Every `Cipher.doFinal` and `update` overload is observed, including the ones that write into an output array or `ByteBuffer` and `doFinal()`. Captured plaintexts are kept only when they will be dumped. Engine diagnostics and the scheduler's pending runnables are reset per run, and a cancel stops a run in the middle instead of after the current invoke.
- `DexBytes.repair` leaves v41 dex containers as they are instead of rewriting the first header with whole-container values. A dex entry in a zip is read up to 256 MiB, and only I/O errors are caught. `VirtualFs` answers a read by file name only when one file has that name.
- A run reports its own recovery: what it loaded (written now or already on disk) and what an earlier run of the session had loaded, apart from the `hidden-*.dex` files left in the output directory, in the log, `report.json` and the diagnosis. A dex already on disk logs "already present at" instead of "written to". USAGE explains the session behavior.
- The candidate scanner logs a dex it cannot parse and falls back to the signature pass when no dex parsed. A Windows path in `nativeApk` keeps its backslashes. The unused `verbose` option is gone, the JSON escaper exists once, and the scripts use the home the JVM reads and avoid GNU-only `sed -i` and `ls --time-style`. `deploy-engine.sh` says when it copied the jar instead of installing it. Diagnosis and code comments no longer carry plan numbers, the native-routine hint names the shipped backend, and the dead guessed-transformation line is gone.
- The `takeUnless { it == 0 }` workaround for the old null encoding is removed (the engine reads `Method.invoke`'s receiver with the encoding since 0.4.11; `requiredEmuVersion` stays 0.4.12).
- New tests: native replay, the signing block (v2, v3, a plain zip), stand-in `loadClass` delegation, the device profile, the extra Cipher overloads, the v41 repair and the file-name read, the config path, the candidate scanner and the run counts.

## 2.3.8

`ClassLoader.findLoadedClass` answers as ART does. On an app-defined loader (a ClassLoader subclass in the app) it returns the classes `Class.forName(name, init, loader)` resolved through that loader, and null otherwise: such a loader cannot define classes on Android. On a dex loader it returns a class the loader's dex files or its parent chain define, and null otherwise. A null name throws NullPointerException. Before, the call reached the host and was denied, the loader object turned Unknown, and every protected `loadClass` aborted on its first branch. `FindLoadedClassTest` pins all four cases.

## 2.3.7

A dex override reached through the stream shim runs in the VM that called it, as a device runs it in the caller's runtime. A reflective `Method.invoke` of a host method on a dex object (an app calling `ClassLoader.loadClass` on its own loader), and a host read of an emulated stream, used to run the dex code in a separate VM over the app-only source, so the override's calls into its own hidden class went to the host and the call aborted. `DexStreamsCallerVmTest` pins both paths.

## 2.3.6

A dex path is used exactly as the app gives it. A path list is split on `:` and empty elements are skipped, as ART's DexPathList does; before, each element was also trimmed, so a file whose name ends in spaces or invisible characters was looked up under another name and never loaded. `DexPathSpecTest` pins names ending in spaces and in zero-width spaces.

## 2.3.5

A File built through reflection keeps its path, as on ART. `new File(parent, child)` names the parent's own path plus the child; before, the reflective constructor joined the child onto whichever File had been built last and returned an object with no path, so `getAbsolutePath()` answered an empty string and a stream opened on that File wrote under the wrong name. A loader that writes a decrypted dex to `code_cache` and passes the File's path to `DexFile.loadDex` now loads it from that path. `ReflectiveFilePathTest` pins the path and the stream.

## 2.3.4

`DexFile.loadClass` answers as ART does. It searches only that DexFile and returns null when the class is not in it; before, it searched every loaded dex and answered Unknown when nothing matched, so an initializer that branches on that null stopped there. A DexFile built from bytes or paths that are all known now remembers which dexes it holds: a class it defines is returned, any other name gives null, and a DexFile of unknown content still answers Unknown. `DexFileLoadClassTest` pins the three cases.

## 2.3.3

The sweep's entry VM runs over the live composite source, so a hidden dex loaded by one initializer is visible to the next `Class.forName`/`getMethod`/`Method.invoke` in the same run. On FaceTec 10.1.320 the loader initializer resolved a class (`kkSS`) from a dex it had just decrypted; the app-only source fabricated a symbol-only handle, the invoke answered Unknown, and the initializer aborted on the first branch of that value, leaving the loader to emulate a compressed stream byte by byte (candidate 5 never finished). `EntryVmSourceTest` pins both sides: the composite VM returns the hidden method's value, an app-only VM returns Unknown. The loader also sizes its buffers from `Runtime.getRuntime().freeMemory()/maxMemory()`; the engine denies `getRuntime` (emu-unsafe), so those answered Unknown on an Unknown receiver and the resulting Unknown `ByteBuffer` poisoned the same path. The values come from `DeviceProfile` (`freeMemoryBytes` 64 MiB, `totalMemoryBytes` 128 MiB, `maxMemoryBytes` 256 MiB, `availableProcessors` 8 by default) instead of the denied runtime; `RuntimeMemoryStubTest` pins the concrete values and the pre-fix Unknown. A `<clinit>` sweep entry point is now class initialization (`Vm.ensureClinit`): the initializer runs at most once in the run's VM, as on ART, and is never called again as a method. Before, the engine initialized the class and the sweep then ran the body a second time; when the initializer could not finish, every static access in that second body started the initialization over in a fresh snapshot VM, decrypting the same payloads each time (10.0.30 `ptc` stalled the sweep with two dexes, 10.1.320's candidate 5 never finished). `EntryPointClinitTest` pins the single run. `DexStreamsShimTest` pins the stream shim's end of stream, Unknown and throw handling and a `ZipInputStream` over it. Needs jadx-emu 0.4.12 (`requiredEmuVersion`), which keeps an initializer that cannot finish failed for the VM; on 0.4.11 an unknown-branch abort is still retried on each access.

## 2.3.2

One VM per run, and a stalled initializer stays stalled. Every entry point of a run now shares one VM, so a class initializer runs in one process instead of once per entry point; the VM is reset at the start of each run. It sets `Vm.failClinitOnLimit`, so an initializer cut off by the step or depth limit stays failed for that VM and its static fields read as Unknown instead of being retried by the next entry point. Needs jadx-emu 0.4.10 (`requiredEmuVersion`). Nothing changes on the host-call paths.

## 2.3.1

This release is the unpacker's side of the engine 0.4.6 recovery chain (the two ship together; split, the earlier versions are recovery-negative on the sample the chain was built for). It needs jadx-emu 0.4.6.

- **Reflective access checks (E13).** The METHOD_INVOKE symbol path and `Constructor.newInstance` apply ART's checks before running the target: null receiver NPE; wrong argument count IAE; null or unconvertible primitive box IAE; non-assignable reference argument IAE; `Constructor.newInstance` on an abstract class throws `InstantiationException`. The errors are `DvmThrowable`, so an emulated try/catch sees them. An Unknown receiver or argument never throws and leaves the call to the engine. `Constructor.newInstance` picks the constructor by the handle's exact parameter types only; a constructor has no receiver argument, so the receiver checks do not apply to it.
- **Three-valued assignability (E14).** The hook's checks throw only on a proven mismatch, walked over superclasses and interfaces from the composite source (hidden dexes included) with the host JVM as the fallback tier; an unresolvable chain proceeds. The unmarked null encoding arrives already read as null; a marked non-array varargs value declines so the engine's handling applies.
- **The loader surface in the recovery chain.** The Application dir getters answer the device paths; `java.io.File` probes answer a device-truth table (app-owned dirs are writable; stock system paths exist but are not writable; every su/Superuser/Magisk artifact does not exist; everything else does not exist) instead of the host or the bundled deny policy; the virtual FS models the reflective `FileOutputStream` surface; `DexFile.loadDex`/`loadClass` are served on the reflective path; the RASP clock and the `DexFile.close` hooks are registered name-only so the symbol handles' placeholder return type matches.
- **A deterministic `VirtualRandom`** (fixed-seed LCG, no host entropy) and a no-op batch (`Random.setSeed`, `Object.<init>`, `FilterInputStream.close`, a null-backed `ThreadLocal`, `DexFile.close`), each safe on the single emulated thread and none touching the host filesystem.

## 2.3.0

The native backend path works again — through the engine's backend registry instead of the removed in-repo adapter.

- `nativeBackend=<id>` now resolves the ENGINE backend (`ctx.emu.nativeBackend(id)`, engine 0.3.0+) and opens a `NativeRequest` from three new settings: `nativeMethods` (`Lcls;->name`, comma-separated), `nativeLibs` (`.so` names, main first) and `nativeAbi`. `nativeApk` selects the APK that holds the libraries — defaults to the jadx input; `.apks` bundles auto-extract their arm64 split.
- The bridge resolves at the first VM build (memoized) rather than at extension init, so extension jar order doesn't matter.
- The dead `NativeBackendProvider` SPI (no implementation since 2.1.0) is removed.
- `EMU_VERSION` default moved to 0.4.1 (the compile pin); `requiredEmuVersion` is now `0.3.0` — the true API floor (`NativeBackend`/`NativeRequest`/`registerNativeBackend`, plus the 0.2.0 `Hooks.after`).
- README/USAGE document the native settings.

Verified: FaceTec 10.0.30 with `nativeBackend=unidbg` — the bridge activates once, both DexGuard libs (`libbf7d.so`, `libc866.so`) load into unidbg, 119 recovered natives arm, default path byte-identical (4 dex, SMOKE: PASS). Capture on that target is gated by the engine's host policy denying reflective `Method.invoke` (the loader dispatches its natives reflectively) — documented in README as the next unlock.

# Changes

## 2.2.1

Maintenance; no behavior change to the recovery path (FaceTec 10.0.30 gate: 4 dex, unchanged).

- `autoSweep()` (headless `autoUnpack=true`) runs on the same worker thread the GUI actions use and waits for it, so the decompile pass can no longer race a GUI click on the shared sweep state.
- `requiredEmuVersion` corrected to `0.2.0` (the extension calls `Hooks.after`, a 0.2.0 API).
- Diagnosis and docs no longer advertise a working `nativeBackend=unidbg` / `nativeMethods=...` path: no `NativeBackendProvider` adapter has shipped since 2.1.0, so the native tier is scan-and-report only.
- Fingerprint documentation constants `$b`/`$d` corrected to `0xAA55AA55` (the stored instruction bytes decode to it).
- `scripts/deploy-engine.sh` now exits 1 when the installed jadx-emu jar count is not exactly one.

# Changes

## 2.2.0

The extension now detects DexGuard's centralized native "return to Java" routine before it runs.
`NativeRoutineScan` scans the APK's `lib/arm64-v8a/*.so` for the six `movz`+`movk` AArch64
constant pairs (0x55AA55AA / 0xAA55AA55 / 0x2A55AA55 into x10/x12/x13) that fingerprint the routine -
the same byte patterns as a YARA rule proven over 27k+ DexGuard APKs. Every match is logged, listed in
`report.json` under `returnToJava` (pattern, file offset, mapped address via the ELF program headers,
register and constant), and the presence of the native tier feeds `diagnosis.txt` with the advice to
run the library through the unidbg backend and hook the reported address.

## 2.1.0

Built against `io.github.flyphantomfly:jadx-emu` 0.2.0 and released under GPLv2. The native-unidbg module and the old CI workflow were dropped, and both are still in the v2.0.0 tag.

The docs and scripts were rewritten after the release. `deploy-engine.sh` now matches the 0.2.0 engine, the smoke-test fixtures are back, `deploy-unidbg.sh` and `WORKSPACE.md` are gone, and the notes about separate 1.x and 2.x engines were removed.

## 2.0.0

Ported to jadx-emu's rewritten hook API (upstream commit ba65619). Recovery, config keys and outputs are the same as 1.0.13. What changed is how the extension talks to the engine: handlers get the running VM, the inline scheduler runs on the VM that dispatched the call, and the engine's diagnostics feed the telemetry. It needs `Hooks.after`, a hook that sees what a call really returned, which is in the engine from 0.2.0.

Checked with the unit tests, 11 end-to-end tests that run real emulated Dalvik, `scripts/smoke.sh` through the real jadx CLI, and FaceTec (4 dex, 421 classDefs, the same four files as 1.0.x). One known problem: the FaceTec sweep took about 12 minutes against about 4 on 1.0.x. Benchmarks ruled out the engine rewrite, `Hooks.after` and the diagnostics sink, and the cause hasn't been found.

## 1.0.13 and earlier

- 1.0.13: `persistHiddenVm` (opt-in) keeps the hidden-dex VM and its static state between stages.
- 1.0.12: an end-to-end pipeline test.
- 1.0.11: a progress line during long sweeps, and `scripts/find-decryptors.sh`.
- 1.0.10: return-value hooks (`addReturn` on engine beta.6). Crypto and decrypt capture now read the real result instead of reproducing it.
- 1.0.9: wider loader coverage: `DelegateLastClassLoader`, in-memory `DexFile`, `addDexPath`, and `InMemoryDexClassLoader` with a single `ByteBuffer`.
- 1.0.8: a readable diagnosis when a run recovers nothing, written to `diagnosis.txt`.
- 1.0.7: an inline scheduler. Thread, Executor and Handler bodies run synchronously in the emulator instead of being denied.
- 1.0.0 to 1.0.6: the first rework of nitanmarcel's original unpacker. AOSP-correct math stubs, a telemetry and config file, crypto capture, multi-stage recovery, a better candidate scanner, the one-click auto-sweep (1.0.2 to 1.0.4) and headless mode through `autoUnpack` (1.0.6).

The 1.x line is frozen at v1.0.13. It needs the older engine and isn't built from this branch.
