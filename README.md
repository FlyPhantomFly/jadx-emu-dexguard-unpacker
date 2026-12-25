# jadx-emu-dexguard-unpacker

An extension for [jadx-emu](https://github.com/FlyPhantomFly/jadx-emu) that recovers the DEX files a DexGuard-protected app decrypts at runtime.

It doesn't break DexGuard's encryption. It runs the app's own loader in the emulator and captures the plaintext dex when the loader receives it, then keeps going in case that dex loads another one.

## How it works

A quick scan of the raw dex ranks the classes most likely to load hidden code. The sweep runs the top ones in the emulator, which acts like a normal, correctly signed, non-debuggable Android device so DexGuard's anti-tamper checks pass. Hooks on the in-memory, file-path and `DexFile` loaders (and reflective `Constructor.newInstance`) catch the plaintext dex. Recovered files get their headers repaired so baksmali, dex2jar and jadx accept them.

## Install

You need jadx 1.5.6 or newer with the jadx-emu engine installed and published to `~/.m2`. This tree requires jadx-emu 0.4.30 at runtime (`requiredEmuVersion`), and by default it compiles and tests against that same version (set `EMU_VERSION` to use another).

```
./scripts/deploy-engine.sh ~/github/jadx-emu    # builds the engine, publishes it to ~/.m2, installs the plugin jar
./scripts/deploy.sh                             # tests, builds and installs this extension
./scripts/smoke.sh                              # must end with SMOKE: PASS
```

Use the path to your own jadx-emu checkout. Restart jadx afterwards. The log should show `jadx-emu 0.4.30 loaded: ...` (or newer) and `dexguard-unpacker v2.4.4`.

## Use

In jadx-gui, open the APK, right-click a class and pick **DexGuard: auto-sweep** from the Jadx Emu menu. It ranks the loader candidates and runs the best ones. Recovered dex files are added to the project.

The other menu items are narrower: scan for loader classes (just the ranking), unpack from the selected class or method, repackage the APK with the recovered dex (unsigned, so sign it with `apksigner` before installing), and cancel a running unpack.

To run it without the GUI, set `autoUnpack=true` in the properties file and run jadx on the APK. The sweep runs during decompilation and logs where the files went.

```
jadx -v -d out app.apk
```

If the app comes as an XAPK or split bundle, extract it and open the base APK, the one with `classes.dex`.

## What you get

Each run writes to `~/.config/jadx/plugins-data/jadx-emu/data/dexguard-unpacker/<input hash>/`:

- `hidden-<sha>.dex`, the recovered dex files
- `report.json`, what was recovered and the emulated environment
- `telemetry.json`, counters for the run (only with `telemetry=true`)
- `diagnosis.txt`, written when nothing was recovered, with the likely cause and what to try
- `crypto/crypto.json`, when real `javax.crypto` decryption was seen

## Native decryptor detection (return to Java)

Before each run the extension scans the APK's `lib/arm64-v8a/*.so` for the fingerprint of DexGuard's
centralized **return-to-Java** routine - the one place a .so's decryption funnels back into Java. The
fingerprint is the six `movz`+`movk` constant pairs the routine builds (0x55AA55AA, 0xAA55AA55,
0x2A55AA55 into x10/x12/x13), field-proven by a YARA rule across 27k+ DexGuard APKs over five months.

A hit is logged (pattern, file offset, memory address), recorded under `returnToJava` in `report.json`,
and turns into a diagnosis line. Actually running the library needs a native backend.
[jadx-emu-native-unidbg](https://github.com/FlyPhantomFly/jadx-emu-native-unidbg) provides one; set
`nativeBackend=unidbg` and see Native decryption below.

## Settings

Everything is optional and lives in `dexguard-unpacker.properties` next to those folders. [USAGE.md](USAGE.md) lists every setting and a troubleshooting table.

## Limits

Many DexGuard apps only encrypt strings and never load hidden dex. On those the run recovers nothing, and `diagnosis.txt` says what it saw. OnePay is one of them.

## Native decryption

When a decryptor lives in a .so, the extension can run it through the engine's native backend. Set in `dexguard-unpacker.properties`:

| key | example | what it does |
|---|---|---|
| nativeBackend | unidbg | id of the registered engine backend (`jadx-emu-native-unidbg` registers `unidbg`). `none` keeps the validated bridge-less path. |
| nativeMethods | Lcom/foo/Bar;->read,Lcom/foo/Baz;->dec | JNI methods the engine may dispatch (name only; all overloads run). |
| nativeLibs | libb4f7.so,libc7d5.so | libraries to load in the backend, main library first. |
| nativeAbi | arm64-v8a | ABI of the libraries. |
| nativeApk | /path/…/split_config.arm64_v8a.apk | the APK that contains the libraries. Defaults to the jadx input; for a bundled app point it at the arm64 split (`.apks` bundles are auto-extracted). |

Requires the jadx-emu 0.4.30+ engine with the unidbg extension installed; the bridge resolves at the first VM build, so extension load order doesn't matter. Note that DexGuard's loaders often invoke their natives reflectively, which the engine's host policy denies. Allow `java.lang.reflect.Method;->invoke` in the host policy (or hook it) when a run shows `HOST_UNKNOWN_INPUT @ java/lang/reflect/Method;->invoke` in the telemetry.

On FaceTec Demo 10.0.30 the 0.4.18 engine with 2.4.0 recovers all four hidden dexes during the sweep with sweepTopN=12, maxSteps=50,000,000, maxDepth=64 and maxMillis=0, and two gated runs have identical counters. Since 2.3.4 the app's initializers find the dex files they write and decrypt more of their payloads, so the sweep does more work than with 2.3.2 (19 s on 0.4.10, 26-27 s on 0.4.11): in an interleaved comparison on the same machine it took about twice as long as 2.3.3's. On FaceTec Demo 10.1.320 the same build recovers eight hidden dexes in a sweep of well under a minute; run it with `--no-src --no-res`, because a full decompile of that app needs over 40 GB. On the same machine 0.4.6 with 2.3.1 had a 5.1-5.3 minute sweep on 10.0.30 (the `di` initializer replayed its decrypt loop), 0.4.3 about 4 minutes, and 0.4.4 recovered none. Earlier timing text here came from a stalled machine and is not comparable.

## Tested on

FaceTec Demo 10.0.30 (4 dex, 405 classDefs) and 10.1.320 (8 dex, 438 classDefs) with 2.4.0, Vodafone (2 dex, 167 classDefs) and PayU (2 dex, 1,679 classDefs, with `clockAdvanceMs=1000`). The Vodafone and PayU numbers are from the 1.0.x releases.

## Community

<p align="center">
  <a href="https://t.me/+WeB9czfzI54zNWY5">
    <img src="https://img.shields.io/badge/Telegram-Reverse%20Engineering%20Discussion-2CA5E0?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram: Reverse Engineering Discussion" />
  </a><br />
  <a href="https://t.me/Fly_Phantom_Fly">
    <img src="https://img.shields.io/badge/Telegram-%40Fly__Phantom__Fly-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram: @Fly_Phantom_Fly" />
  </a>
</p>

## Credits and license

Forked from nitanmarcel's jadx-emu-dexguard-unpacker and extended. GPLv2, see `LICENSE` and `NOTICE`.
