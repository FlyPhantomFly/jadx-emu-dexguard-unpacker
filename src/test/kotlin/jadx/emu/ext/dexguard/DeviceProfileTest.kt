package jadx.emu.ext.dexguard

import jadx.plugins.emu.api.Hooks
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** The device profile describes one consistent device: its SDK, release name and fingerprint agree, whatever the app targets. */
class DeviceProfileTest {
    @Test fun theDeviceSdkDoesNotFollowTheAppsTargetSdk() {
        assertEquals(33, DeviceProfile.deviceSdk(minSdk = 24))
        assertEquals(34, DeviceProfile.deviceSdk(minSdk = 34))
    }

    @Test fun releaseNamesCoverCurrentSdks() {
        assertEquals("13", DeviceProfile.release(33))
        assertEquals("14", DeviceProfile.release(34))
        assertEquals("15", DeviceProfile.release(35))
        assertEquals("16", DeviceProfile.release(36))
    }

    @Test fun theFingerprintNamesTheProfilesRelease() {
        for (sdk in listOf(33, 34, 35)) {
            val p = DeviceProfile(sdkInt = sdk)
            assertTrue(p.fingerprint.contains(":" + DeviceProfile.release(sdk) + "/"), p.fingerprint)
        }
    }

    @Test fun processIdsComeFromTheProfile() {
        val limits = jadx.plugins.emu.exec.ExecLimits(maxSteps = 10_000, maxMillis = 5_000, maxDepth = 8)
        val source = EmuTestDex.assemble(EmuTestDex.cls("LP;", EmuTestDex.staticMethod("pid()I", 1, """
            invoke-static {}, Landroid/os/Process;->myPid()I
            move-result v0
            return v0
        """) + EmuTestDex.staticMethod("uid()I", 1, """
            invoke-static {}, Landroid/os/Process;->myUid()I
            move-result v0
            return v0
        """)))
        val hooks = Hooks()
        OpaqueConstants.register(ExtHooks(hooks), DeviceProfile(pid = 7001, uid = 10123))
        val vm = jadx.plugins.emu.exec.EngineContext(source, limits, jadx.plugins.emu.exec.HostBoundary(), hooks).newVm(limits, androidEnvUnknown = false)
        assertEquals(7001, vm.invoke(EmuTestDex.method(source, "LP;", "pid()I")))
        assertEquals(10123, vm.invoke(EmuTestDex.method(source, "LP;", "uid()I")))
    }
}
