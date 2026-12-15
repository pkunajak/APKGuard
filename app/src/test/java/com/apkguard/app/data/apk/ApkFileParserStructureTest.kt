package com.apkguard.app.data.apk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ApkFileParserStructureTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `detects embedded executables, native libs, and packer indicators`() {
        val apk = tempFolder.newFile("packed.apk")
        ZipOutputStream(apk.outputStream()).use { zos ->
            listOf(
                "AndroidManifest.xml",
                "classes.dex",
                "assets/payload.apk",
                "res/raw/stage2.dex",
                "lib/arm64-v8a/libjiagu.so",
                "lib/arm64-v8a/libnative.so",
            ).forEach { entryName ->
                zos.putNextEntry(ZipEntry(entryName))
                zos.write("x".toByteArray())
                zos.closeEntry()
            }
        }

        val info = ApkFileParser().inspectStructure(apk)
        assertEquals(listOf("assets/payload.apk", "res/raw/stage2.dex"), info.embeddedExecutables)
        assertEquals(listOf("libjiagu.so", "libnative.so"), info.nativeLibraries)
        assertTrue(info.packerIndicators.contains("libjiagu"))
    }
}
