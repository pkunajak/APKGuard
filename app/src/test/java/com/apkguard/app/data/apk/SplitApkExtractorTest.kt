package com.apkguard.app.data.apk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SplitApkExtractorTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `prefers base_apk over config splits`() {
        val bundle = writeZip(
            "bundle.xapk",
            mapOf(
                "config.arm64_v8a.apk" to "arm64-bytes-longer-than-nothing".toByteArray(),
                "split_config.th.apk" to "th".toByteArray(),
                "base.apk" to "REAL_BASE".toByteArray(),
            ),
        )
        val out = tempFolder.newFile("out.apk")
        val extracted = SplitApkExtractor.extractBaseApk(bundle, out)
        assertNotNull(extracted)
        assertEquals(3, extracted!!.apkEntryCount)
        assertEquals("REAL_BASE", out.readText())
    }

    @Test
    fun `falls back to non-split-config apk entry for xapk package naming`() {
        val bundle = writeZip(
            "app.xapk",
            mapOf(
                "manifest.json" to "{}".toByteArray(),
                "com.example.app.apk" to "XAPK_MAIN".toByteArray(),
                "config.xxhdpi.apk" to "dpi".toByteArray(),
            ),
        )
        val out = tempFolder.newFile("out2.apk")
        val extracted = SplitApkExtractor.extractBaseApk(bundle, out)
        assertNotNull(extracted)
        assertEquals(2, extracted!!.apkEntryCount)
        assertEquals("XAPK_MAIN", out.readText())
    }

    @Test
    fun `returns null when archive has no apk entries`() {
        val bundle = writeZip("empty.apks", mapOf("README.txt" to "hi".toByteArray()))
        val out = tempFolder.newFile("out3.apk")
        assertNull(SplitApkExtractor.extractBaseApk(bundle, out))
    }

    private fun writeZip(name: String, entries: Map<String, ByteArray>): File {
        val f = tempFolder.newFile(name)
        ZipOutputStream(f.outputStream()).use { zos ->
            for ((entryName, bytes) in entries) {
                zos.putNextEntry(ZipEntry(entryName))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return f
    }
}
