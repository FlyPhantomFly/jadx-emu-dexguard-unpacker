---
name: dexguard-decryptor-probe
description: Trace a DexGuard decryptor chain in the jadx-emu unpacker to the first non-concrete value — hookAfter probes on getBytes/arraycopy/the decryptor, reflection-entry probes for forName and Array.newInstance, and the proven gotchas that silently invalidate a probe run. Use when recovered classes build tables through Class.forName/getDeclaredMethod/Array.newInstance that read as unknown, or when a probe run produces no output at all.
---

# Decryptor-chain value probe (jadx-emu-dexguard-unpacker)

## When

A sweep recovers dexes but the loader's reflective dispatch table build diverges — e.g.
`HOST_UNKNOWN_INPUT java.lang.reflect.Array;->newInstance ... at Lcls;-><clinit>()V@offset`
in the run log with `LogSink` call sites, and you need to know WHICH value in the chain is
non-concrete before proposing a fix.

## Proven gotchas (each one silently invalidates a probe run)

1. **Duplicate extension jars**: the loader loads the OLDEST jar with the same extension id
   and *skips* the new one (`WARN ... duplicate extension id ... skipping`). Verify exactly
   one jar: `ls ~/.config/jadx/plugins-data/jadx-emu/extensions/ | grep dexguard` — delete
   the stale one or your new code never runs (this cost a full probe cycle).
2. **Kotlin `\$` escaping**: a pattern written as `"Lcls;->\$\$f"` compiles to a string
   containing literal backslashes (`\$\$f`) and never matches. The working form is
   `"Lcls;->\$\$f"` in source producing `Lcls;->$$f`. Verify the compiled constant:
   `unzip -p build/libs/<jar> <Class>.class | strings | grep <pattern>`.
3. **Unknown logger names are invisible**: a probe logging through
   `LoggerFactory.getLogger("jadx-emu.vmprobe")` produced no output while the same lines
   through the `jadx.plugins.emu.exec.LogSink` logger did. Log probes through a logger that
   already appears in `-v` runs.

## The probes (removed after the chain resolved — re-add per this recipe when needed)

The hookAfter probes below lived in `DexGuardExtension.init` and the engine-side entry
probes in `Interpreter.kt`; both sets were **stripped from the trees** once the
getComponentType wall was resolved (engine 0.4.2). Register on `hooks.raw` (hooks run
before the host policy) when re-instrumenting:

- `hookAfter("Ljava/lang/String;->getBytes")` filtered by `receiver.length > 500` — the
  encrypted blob round-trip (`$$d:[B`, 1156 bytes on FaceTec 10.0.30; head bytes prove it).
- `hookAfter("Ljava/lang/System;->arraycopy")` filtered by `src.size > 500` — dest content
  after the copy.
- `hookAfter("Lcom/facetec/zoomlogin/ptc;->\$\$f")` — args + result; `$$f` builds its
  result as `String(new-array (41-p0) bytes from $$d[p1+…])` (smali at
  `com/facetec/zoomlogin/ptc.smali` line 165).
- Engine-side entry probes (in `Interpreter.kt`, temporary — removed with the others): a
  log line at the `forName` branch (name + `nameKnown`) and at the `reflectArray`
  "newInstance" branch (`arg0` + its runtime class). These answer "did the value reach
  the dispatcher concrete".
- Receiver-identity probes at the host dispatch points (`HostExec.invokeInstance` AND
  `invokeResolved`) — the original mistake was logging `lastReceiver*` state that only
  `invokeInstance` updates: the dismantled getComponentType denials fire in
  `invokeResolved`, so the logged receiver was stale (the constant-Integer artifact, now
  documented in `~/github/jadx-emu/reports/getcomponenttype-wall-2026-11-25.md`). Read
  the receiver at the denial itself.

## Observed on FaceTec 10.0.30 (all concrete to the dispatcher)

`$$d` 1156 bytes concrete; `$$f` 505 calls all real Strings (`android.graphics.PointF`,
`com/facetec/zoomlogin/assertAppIsShielded`, …); every `forName` arg `nameKnown=true`;
`Array.newInstance` proceeds for `DvmClass` args. The `getComponentType` wall behind the
remaining refusals was subsequently resolved in the engine (0.4.2 `invokeHandle`
routing) — the earlier "unwrapped receiver / Integer" reading was a stale-probe
artifact (SUMMARY-2026-11-22-2.md Addendum 8 → corrected in Addendum 9; full evidence
in `~/github/jadx-emu/reports/getcomponenttype-wall-2026-11-25.md`).

## Verify

```bash
grep "\[probe\]" <run.log>     # the probe lines appear during the sweep
grep "jadx-emu: probe" <run.log> # the engine-side entry probes
```

**After every run, copy the hidden-VM telemetry — it resets per run.** The engine LOG
only covers the engine VM; the hidden-dex VM's diagnostics bypass it entirely
(`EngineDiagnostics` records counters only — the reason and `Lcaller;->m@offset` are
discarded there — and `HiddenDex.kt` documents the bypass: "its diagnostics go to
EngineDiagnostics, not the engine's log sink"). So:

```bash
cp ~/.config/jadx/plugins-data/jadx-emu/data/dexguard-unpacker/<inputhash>/telemetry.json \
   /tmp/telemetry-<runname>.json                     # immediately after the run
grep -o '"engine.ABORTED[^"]*": [0-9]*' /tmp/telemetry-<runname>.json   # hidden-VM aborts
grep -o '"engine.ABORTED @ [^"]*"' /tmp/telemetry-<runname>.json | sort | uniq -c
```

Never report a run as "abort-free" without naming which log was checked — a clean run
log does not clear the hidden VM (the 2026-11-25 FaceTec post-fix run had 0 abort lines
in the engine log and 27 `engine.ABORTED` diagnostics in its telemetry). To make the
hidden-VM reasons and sites attributable, extend `EngineDiagnostics.report` with a
`engine.detail <KIND> @ <ref> @ <site> reason=<detail>` counter (temporary — strip it
after the analysis, as done for the 2026-11-25 abort/loop analysis).
