package com.apkguard.app.domain.scanner

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StringsAnalyzerTest {

    @Test
    fun `extracts and dedupes urls`() {
        val result = StringsAnalyzer.analyze(
            "visit https://api.example.com/v1 and again https://api.example.com/v1 plus http://ads.other.net/x.",
        )
        assertEquals(listOf("http://ads.other.net/x", "https://api.example.com/v1"), result.urls)
    }

    @Test
    fun `filters benign and version-like ips but keeps real ones`() {
        val result = StringsAnalyzer.analyze(
            "127.0.0.1 localhost; version 1.2.3.4 build; home 192.168.1.5; c2 45.77.212.36",
        )
        assertTrue(result.rawIps.contains("45.77.212.36"))
        assertTrue(result.rawIps.contains("192.168.1.5"))
        assertFalse(result.rawIps.contains("127.0.0.1"))
        assertFalse(result.rawIps.contains("1.2.3.4"))
    }

    @Test
    fun `looksLikeVersionNumber heuristic`() {
        assertTrue(StringsAnalyzer.looksLikeVersionNumber("1.2.3.4"))
        assertFalse(StringsAnalyzer.looksLikeVersionNumber("192.168.1.5"))
        assertFalse(StringsAnalyzer.looksLikeVersionNumber("45.77.212.36"))
    }

    @Test
    fun `detects root and dynamic-loading keywords case-insensitively`() {
        val result = StringsAnalyzer.analyze(
            "runtime.exec(\"/system/xbin/su\") with DexClassLoader after chmod 777",
        )
        assertTrue(result.keywordHits.contains("/system/xbin/su"))
        assertTrue(result.keywordHits.contains("DexClassLoader"))
        assertTrue(result.keywordHits.contains("chmod 777"))
        assertTrue(result.rootToolHits.isNotEmpty())
        assertTrue(result.hasDexClassLoader)
    }

    @Test
    fun `clean text yields nothing`() {
        val result = StringsAnalyzer.analyze("hello world nothing to see here")
        assertTrue(result.urls.isEmpty() && result.rawIps.isEmpty() && result.keywordHits.isEmpty())
    }

    @Test
    fun `private range ips are never treated as version numbers`() {
        assertFalse(StringsAnalyzer.looksLikeVersionNumber("10.0.0.2"))
        assertFalse(StringsAnalyzer.looksLikeVersionNumber("172.16.0.1"))
    }

    @Test
    fun `filters invalid ipv4 octets above 255`() {
        val result = StringsAnalyzer.analyze("bad 999.888.777.666 and 256.0.0.1 vs good 45.77.212.36")
        assertEquals(listOf("45.77.212.36"), result.rawIps)
        assertFalse(StringsAnalyzer.isValidIpv4("256.0.0.1"))
        assertTrue(StringsAnalyzer.isValidIpv4("45.77.212.36"))
    }

    @Test
    fun `detects content sms uri`() {
        val result = StringsAnalyzer.analyze("Uri.parse(\"content://sms/inbox\")")
        assertTrue(result.hasSmsContentUri)
    }

    @Test
    fun `filters boilerplate schema urls while keeping app urls and detects webhooks`() {
        val result = StringsAnalyzer.analyze(
            "http://schemas.android.com/apk/res/android " +
                "https://www.w3.org/2001/XMLSchema " +
                "http://insecure.c2.example/gate " +
                "https://api.telegram.org/bot123456:ABC/sendMessage " +
                "InMemoryDexClassLoader Runtime.getRuntime().exec",
        )
        assertFalse(result.urls.any { it.contains("schemas.android.com") || it.contains("w3.org") })
        assertEquals(listOf("http://insecure.c2.example/gate"), result.cleartextUrls)
        assertEquals(1, result.c2WebhookHits.size)
        assertTrue(result.hasDexClassLoader)
        assertTrue(result.hasShellExec)
    }
}
