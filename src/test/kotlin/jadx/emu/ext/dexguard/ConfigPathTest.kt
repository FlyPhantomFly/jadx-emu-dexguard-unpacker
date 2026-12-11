package jadx.emu.ext.dexguard

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.slf4j.helpers.NOPLogger
import java.nio.file.Files
import java.nio.file.Path

/** A Windows path in nativeApk keeps its backslashes; other values still follow .properties escapes. */
class ConfigPathTest {
    @TempDir lateinit var dir: Path

    @Test fun aWindowsNativeApkPathSurvives() {
        Files.writeString(dir.resolve("dexguard-unpacker.properties"), "nativeApk=C:\\Users\\me\\apps\\base.apk\nsweepClasses=a.B\\u002cc.D\n")
        val c = ExtensionConfig.load(dir, NOPLogger.NOP_LOGGER)
        assertEquals("C:\\Users\\me\\apps\\base.apk", c.nativeApk)
        assertEquals(listOf("a.B", "c.D"), c.sweepClasses)
    }
}
