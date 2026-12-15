package com.apkguard.app.data.apk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ApkSigningBlockReaderTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    // Real self-signed X.509 DER certificate: CN=ApkGuard Test, O=Test, C=TH
    private val testCertDer: ByteArray = Base64.getDecoder().decode(
        "MIIDCzCCAfOgAwIBAgIIXgMJQSU0lU0wDQYJKoZIhvcNAQEMBQAwNDELMAkGA1UE" +
            "BhMCVEgxDTALBgNVBAoTBFRlc3QxFjAUBgNVBAMTDUFwa0d1YXJkIFRlc3QwHhcN" +
            "MjYxMjE0MDk1MDAwWhcNMzYxMjExMDk1MDAwWjA0MQswCQYDVQQGEwJUSDENMAsG" +
            "A1UEChMEVGVzdDEWMBQGA1UEAxMNQXBrR3VhcmQgVGVzdDCCASIwDQYJKoZIhvcN" +
            "AQEBBQADggEPADCCAQoCggEBAKTfuF04dXOY/zfMFXt/B4GciCkQ59wpb2kOiIFx" +
            "AF31Q0kAP2ULGozaxX++KDyDQELTBabPJYN5FhsztZxRx5jJpEMblFrNhcUkoWG+" +
            "GfU9pmI9ilVXlKumzDFIrBJVw7+OubZD5rQTXQlQ4amavw+hUv8eKoForyuUlYfC" +
            "MK8/PkhsFl8N+jy6aA9tTIZP+YqEO7ww6bxCtWa4E0GgF4A4xJXXY8fq2/HuhC0O" +
            "BcGntJ9bmqnGBlMhiYF1XXdQYKMOmTOgCzQw3WeNeJhEglcmo09wB0T0aPE2HEN+" +
            "ZBmV9bxvF3dHmti1agFRc1ur1gNGyrOO4HPvywc7VNrjE2kCAwEAAaMhMB8wHQYD" +
            "VR0OBBYEFI6WFgZ8DYl/FkjsItpfvJQlritEMA0GCSqGSIb3DQEBDAUAA4IBAQCd" +
            "ChG+88Kch0e09PuccfGX1xAJ8ZALDmVYtmemToFr6WRgl4tp1LLmYt0DCbSqiMkp" +
            "JfWbV7zo0ImbM/F0/XdHuGmTV9xCUnEvqebXf96LfJ82rbUiaJq7jo6KVEyV4/tm" +
            "A/lm/xfglKVoxmdVBqVOSGjk3yOlZXCA0aZIThfvGrQ1v+sCpTxz9WY6uEfvfF6g" +
            "zf+eB5ijfJMNJr8n21OkD1hiHcNiBFTcgfR8voSIm4u3uZk7KVEOnfK33uLKPXMp" +
            "SLnibkk3+MkqkxlBtjTvYY8VrjzdzJGkTNlN9oAI3jtscs281mKXLeqL8TGv/ldq" +
            "0MfLRkE/aAjwJtJCHwvj",
    )

    @Test
    fun `detects v2-only signing block and extracts certificate`() {
        val apk = buildApkWithSigningBlock(
            pairs = listOf(0x7109871aL to buildSignerSchemeValue(testCertDer)),
        )
        val result = ApkSigningBlockReader.read(apk)
        assertTrue(result.hasV2)
        assertFalse(result.hasV3)
        assertEquals(1, result.certificates.size)
        assertTrue(result.certificates[0].subject.contains("ApkGuard Test"))
        assertNotNull(result.certificates[0].sha256)
    }

    @Test
    fun `detects v3-only signing block and extracts certificate`() {
        val apk = buildApkWithSigningBlock(
            pairs = listOf(0xf05368c0L to buildSignerSchemeValue(testCertDer)),
        )
        val result = ApkSigningBlockReader.read(apk)
        assertFalse(result.hasV2)
        assertTrue(result.hasV3)
        assertEquals(1, result.certificates.size)
        assertTrue(result.certificates[0].subject.contains("ApkGuard Test"))
    }

    @Test
    fun `detects v3_1 signing block and extracts certificate`() {
        val apk = buildApkWithSigningBlock(
            pairs = listOf(0x1b93ad61L to buildSignerSchemeValue(testCertDer)),
        )
        val result = ApkSigningBlockReader.read(apk)
        assertFalse(result.hasV2)
        assertTrue(result.hasV3)
        assertEquals(1, result.certificates.size)
    }

    @Test
    fun `detects combined v2 and v3 blocks and deduplicates certificates`() {
        val value = buildSignerSchemeValue(testCertDer)
        val apk = buildApkWithSigningBlock(
            pairs = listOf(
                0x7109871aL to value,
                0xf05368c0L to value,
            ),
        )
        val result = ApkSigningBlockReader.read(apk)
        assertTrue(result.hasV2)
        assertTrue(result.hasV3)
        assertEquals(1, result.certificates.size)
    }

    @Test
    fun `plain zip without signing block returns false and no certificates`() {
        val file = tempFolder.newFile("plain.apk")
        file.writeBytes(createMinimalZip())
        val result = ApkSigningBlockReader.read(file)
        assertFalse(result.hasV2)
        assertFalse(result.hasV3)
        assertTrue(result.certificates.isEmpty())
    }

    @Test
    fun `mismatched leading block size is rejected`() {
        val apk = buildApkWithSigningBlock(
            pairs = listOf(0x7109871aL to buildSignerSchemeValue(testCertDer)),
            corruptLeadingSize = true,
        )
        val result = ApkSigningBlockReader.read(apk)
        assertFalse(result.hasV2)
        assertFalse(result.hasV3)
        assertTrue(result.certificates.isEmpty())
    }

    @Test
    fun `ignores fake eocd signature inside zip comment`() {
        val fakeComment = byteArrayOf(
            0x50, 0x4b, 0x05, 0x06,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        )
        val apk = buildApkWithSigningBlock(
            pairs = listOf(0x7109871aL to buildSignerSchemeValue(testCertDer)),
            zipComment = fakeComment,
        )
        val result = ApkSigningBlockReader.read(apk)
        assertTrue(result.hasV2)
        assertFalse(result.hasV3)
        assertEquals(1, result.certificates.size)
    }

    // ---------------------------------------------------------------- helpers

    private fun createMinimalZip(): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("manifest".toByteArray())
            zos.closeEntry()
        }
        return baos.toByteArray()
    }

    private fun lengthPrefixed(payload: ByteArray): ByteArray =
        ByteBuffer.allocate(4 + payload.size).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(payload.size)
            .put(payload)
            .array()

    private fun buildSignerSchemeValue(certDer: ByteArray): ByteArray {
        val digests = lengthPrefixed(ByteArray(0))
        val certs = lengthPrefixed(lengthPrefixed(certDer))
        val signedData = lengthPrefixed(digests + certs)
        val signer = lengthPrefixed(signedData)
        return lengthPrefixed(signer)
    }

    private fun buildApkWithSigningBlock(
        pairs: List<Pair<Long, ByteArray>>,
        corruptLeadingSize: Boolean = false,
        zipComment: ByteArray = ByteArray(0),
    ): File {
        val baseZip = createMinimalZip()
        val eocdIdx = findEocd(baseZip)
        val cdOffset = ByteBuffer.wrap(baseZip, eocdIdx + 16, 4)
            .order(ByteOrder.LITTLE_ENDIAN).int

        val entriesPart = baseZip.copyOfRange(0, cdOffset)
        val cdAndEocd = baseZip.copyOfRange(cdOffset, baseZip.size)

        val pairsStream = ByteArrayOutputStream()
        for ((id, value) in pairs) {
            val pairLen = 4L + value.size
            val hdr = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN)
                .putLong(pairLen)
                .putInt(id.toInt())
                .array()
            pairsStream.write(hdr)
            pairsStream.write(value)
        }
        val pairsBytes = pairsStream.toByteArray()

        // blockSize = pairs + footer(8 + 16)
        val blockSize = pairsBytes.size.toLong() + 24L
        val leadingSize = if (corruptLeadingSize) blockSize + 16L else blockSize

        val sigBlock = ByteArrayOutputStream().apply {
            write(ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(leadingSize).array())
            write(pairsBytes)
            write(ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(blockSize).array())
            write("APK Sig Block 42".toByteArray(Charsets.US_ASCII))
        }.toByteArray()

        // Update cdOffset in the EOCD of cdAndEocd and append optional comment
        val eocdInTail = findEocd(cdAndEocd)
        val newCdOffset = cdOffset + sigBlock.size
        val updatedTail = cdAndEocd.copyOf(eocdInTail + 22 + zipComment.size)
        val bb = ByteBuffer.wrap(updatedTail).order(ByteOrder.LITTLE_ENDIAN)
        bb.putInt(eocdInTail + 16, newCdOffset)
        bb.putShort(eocdInTail + 20, zipComment.size.toShort())
        if (zipComment.isNotEmpty()) {
            System.arraycopy(zipComment, 0, updatedTail, eocdInTail + 22, zipComment.size)
        }

        val outFile = tempFolder.newFile("test_${System.nanoTime()}.apk")
        outFile.writeBytes(entriesPart + sigBlock + updatedTail)
        return outFile
    }

    private fun findEocd(bytes: ByteArray): Int {
        for (i in bytes.size - 22 downTo 0) {
            if (bytes[i] == 0x50.toByte() && bytes[i + 1] == 0x4b.toByte() &&
                bytes[i + 2] == 0x05.toByte() && bytes[i + 3] == 0x06.toByte()
            ) {
                return i
            }
        }
        error("EOCD not found")
    }
}
