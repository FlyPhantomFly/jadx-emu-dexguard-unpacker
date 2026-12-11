package jadx.emu.ext.dexguard

/**
 * Configurable fake-device/environment description used by the context, package-manager and
 * host-property stubs. minSdk/targetSdk are filled from the manifest by AppInfo; the rest are
 * plausible defaults for a modern Pixel and can be edited to match a target's RASP expectations.
 */
internal data class DeviceProfile(
    var minSdk: Int = 24,
    var targetSdk: Int = 33,
    var sdkInt: Int = 33,
    var manufacturer: String = "Google",
    var brand: String = "google",
    var model: String = "Pixel 6",
    var device: String = "oriole",
    var product: String = "oriole",
    var hardware: String = "oriole",
    var fingerprint: String = fingerprintFor(sdkInt),
    var tags: String = "release-keys",
    var type: String = "user",
    var androidId: String = "a1b2c3d4e5f60718",
    var installerPackage: String? = "com.android.vending",
    var debuggable: Boolean = false,
    var pid: Int = 4242,
    var uid: Int = 10042,
    /**
     * The runtime memory report the loader reads through `Runtime.freeMemory()/maxMemory()/totalMemory()`.
     * The engine denies `Runtime.getRuntime()` (emu-unsafe), so the unpacker answers these itself; the
     * defaults are a plausible Pixel 6 heap (64 MiB free of 128 MiB total, 256 MiB max) and its 8 cores.
     */
    var freeMemoryBytes: Long = 64L * 1024 * 1024,
    var totalMemoryBytes: Long = 128L * 1024 * 1024,
    var maxMemoryBytes: Long = 256L * 1024 * 1024,
    var availableProcessors: Int = 8,
) {
    companion object {
        /** The profile's Pixel 6 runs Android 13 (API 33); an app whose minSdk is higher gets the release it needs to install. */
        fun deviceSdk(minSdk: Int): Int = maxOf(33, minSdk)

        /** `Build.VERSION.RELEASE` for an API level. */
        fun release(sdk: Int): String = when (sdk) {
            36 -> "16"; 35 -> "15"; 34 -> "14"; 33 -> "13"; 32, 31 -> "12"; 30 -> "11"; 29 -> "10"; 28 -> "9"
            27 -> "8.1"; 26 -> "8.0"; 25 -> "7.1"; 24 -> "7.0"; 23 -> "6.0"; else -> sdk.toString()
        }

        /**
         * The Pixel 6 fingerprint for an API level. API 33 is a real oriole build; for another level the release
         * field follows the level and the build id stays, so the fingerprint and `Build.VERSION` agree. Set
         * `device.fingerprint` from a real device when a target checks the build id itself.
         */
        fun fingerprintFor(sdk: Int): String = "google/oriole/oriole:${release(sdk)}/TQ3A.230805.001/10316531:user/release-keys"
    }
}
