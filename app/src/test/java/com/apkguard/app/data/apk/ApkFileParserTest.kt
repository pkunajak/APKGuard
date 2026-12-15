package com.apkguard.app.data.apk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ApkFileParserTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val parser = ApkFileParser()

    @Test
    fun `sha256 matches known digest`() {
        val file = tempFolder.newFile("hello.bin")
        file.writeBytes("hello".toByteArray())
        assertEquals(
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            parser.sha256(file),
        )
    }

    @Test
    fun `countDexFiles counts classes dex entries only`() {
        val apk = writeZip(
            "multi.apk",
            mapOf(
                "classes.dex" to "1".toByteArray(),
                "classes2.dex" to "2".toByteArray(),
                "classes3.dex" to "3".toByteArray(),
                "assets/extra.dex" to "x".toByteArray(),
                "AndroidManifest.xml" to "m".toByteArray(),
            ),
        )
        assertEquals(3, parser.countDexFiles(apk))
    }

    @Test
    fun `hasV1Signature detects META-INF RSA DSA EC entries`() {
        val signed = writeZip("signed.apk", mapOf("META-INF/CERT.RSA" to "sig".toByteArray()))
        val unsigned = writeZip("unsigned.apk", mapOf("META-INF/MANIFEST.MF" to "m".toByteArray()))
        assertTrue(ApkFileParser.hasV1Signature(signed))
        assertFalse(ApkFileParser.hasV1Signature(unsigned))
    }

    @Test
    fun `scanStrings scans dex and assets cleanly and respects budget`() {
        val apk = writeZip(
            "strings.apk",
            mapOf(
                "classes.dex" to "https://evil.example.com/a".toByteArray(),
                "assets/config.txt" to "DexClassLoader 45.77.212.36".toByteArray(),
                "res/raw/ignored.txt" to "https://should.not.scan.example.com".toByteArray(),
            ),
        )
        val result = parser.scanStrings(apk)
        assertEquals(listOf("https://evil.example.com/a"), result.urls)
        assertEquals(listOf("45.77.212.36"), result.rawIps)
        assertTrue(result.hasDexClassLoader)

        val tinyBudget = parser.scanStrings(apk, perEntryBudgetBytes = 4L, totalBudgetBytes = 4L)
        assertTrue(tinyBudget.urls.isEmpty())
    }

    @Test(expected = ApkFileParser.ApkParseException::class)
    fun `parseManifest throws ApkParseException on invalid file`() {
        val broken = tempFolder.newFile("broken.apk")
        broken.writeText("not an apk")
        parser.parseManifest(broken)
    }

    private fun writeZip(name: String, entries: Map<String, ByteArray>): File {
        val file = tempFolder.newFile(name)
        ZipOutputStream(file.outputStream()).use { zos ->
            for ((entryName, bytes) in entries) {
                zos.putNextEntry(ZipEntry(entryName))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return file
    }
}
