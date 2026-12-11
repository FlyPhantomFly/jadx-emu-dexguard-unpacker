package jadx.emu.ext.dexguard

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files

class RunReportTest {

    @Test fun returnToJavaSection() {
        val hit = NativeRoutineScan.Result(
            "libdg.so", "arm64-v8a", listOf(
                NativeRoutineScan.Match("\$a", 0x210, 0x20010, 12, 0x55AA55AA),
                NativeRoutineScan.Match("\$f", 0x420, 0x20220, 13, 0x2A55AA55),
            ),
        )
        val path = Files.createTempFile("report", ".json")
        path.toFile().deleteOnExit()
        try {
            RunReport.write(path, emptyList(), emptyList(), DeviceProfile(), "com.example", listOf(hit))
            val json = Files.readString(path)
            assertTrue(json.contains("\"returnToJava\""))
            assertTrue(json.contains("\"found\": true"))
            assertTrue(json.contains("\"lib\": \"libdg.so\""))
            assertTrue(json.contains("\"pattern\": \"\$a\""))
            assertTrue(json.contains("\"virtualAddress\": \"0x00020010\""))
            assertTrue(json.contains("\"constant\": \"0x55aa55aa\""))
            assertTrue(json.contains("\"register\": 12"))
            // Braces are balanced (a handcrafted writer could go one off).
            assertEquals(json.count { it == '{' }, json.count { it == '}' })
            assertEquals(json.count { it == '[' }, json.count { it == ']' })
        } finally {
            Files.deleteIfExists(path)
        }
    }

    @Test fun returnToJavaAbsentWhenNothingFound() {
        val path = Files.createTempFile("report", ".json")
        path.toFile().deleteOnExit()
        try {
            RunReport.write(path, emptyList(), emptyList(), DeviceProfile(), null)
            val json = Files.readString(path)
            assertTrue(json.contains("\"found\": false"))
            assertTrue(json.contains("\"libs\": [\n    ]"))
        } finally {
            Files.deleteIfExists(path)
        }
    }

    @Test fun theRunsOwnRecoveryIsReportedApartFromTheFilesOnDisk() {
        val path = java.nio.file.Files.createTempFile("report", ".json")
        try {
            // three hidden-*.dex files are on disk from earlier runs; this run loaded one (already on disk) and met one an earlier run loaded
            val dex = ByteArray(0x70).also { "dex\n035\u0000".toByteArray().copyInto(it) }
            RunReport.write(path, listOf(dex, dex, dex), emptyList(), DeviceProfile(), null, emptyList(), RunCounts(loaded = 1, written = 0, onDisk = 1, earlierThisSession = 1))
            val text = java.nio.file.Files.readString(path)
            org.junit.jupiter.api.Assertions.assertTrue(text.contains("\"recoveredCount\": 2,"), text)
            org.junit.jupiter.api.Assertions.assertTrue(text.contains("\"alreadyOnDisk\": 1,"), text)
            org.junit.jupiter.api.Assertions.assertTrue(text.contains("\"alreadyLoadedThisSession\": 1,"), text)
            org.junit.jupiter.api.Assertions.assertTrue(text.contains("\"filesInOutDir\": 3,"), text)
        } finally { java.nio.file.Files.deleteIfExists(path) }
    }
}
