package com.apkguard.app.data.share

import com.apkguard.app.domain.model.AppIdentity
import com.apkguard.app.domain.model.Finding
import com.apkguard.app.domain.model.FindingCategory
import com.apkguard.app.domain.model.LocalizedText
import com.apkguard.app.domain.model.PermissionInfo
import com.apkguard.app.domain.model.RiskLevel
import com.apkguard.app.domain.model.ScanReport
import com.apkguard.app.domain.model.Severity
import com.apkguard.app.domain.model.Verdict
import com.apkguard.app.domain.model.VtSummary
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportFormatterTest {

    private fun sampleReport(): ScanReport = ScanReport(
        identity = AppIdentity(
            appName = "Sample App",
            packageName = "com.example.sample",
            versionName = "2.1.0",
            versionCode = 21L,
            minSdk = 26,
            targetSdk = 34,
            installerPackage = "com.android.vending",
            firstInstallTimeMs = null,
            isInstalledApp = true,
        ),
        sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        permissions = listOf(
            PermissionInfo(
                name = "android.permission.READ_SMS",
                risk = RiskLevel.DANGEROUS,
                severity = Severity.HIGH,
                description = LocalizedText("อ่าน SMS", "Reads SMS"),
                granted = true,
            ),
        ),
        signature = null,
        stringsScan = null,
        dexCount = 2,
        findings = listOf(
            Finding(
                id = "low:first",
                category = FindingCategory.MANIFEST,
                severity = Severity.LOW,
                title = LocalizedText("ความเสี่ยงต่ำ", "Low finding"),
                detail = LocalizedText("รายละเอียดต่ำ", "Low detail"),
            ),
            Finding(
                id = "crit:second",
                category = FindingCategory.VIRUSTOTAL,
                severity = Severity.CRITICAL,
                title = LocalizedText("ความเสี่ยงวิกฤต", "Critical finding"),
                detail = LocalizedText("รายละเอียดวิกฤต", "Critical detail"),
            ),
        ),
        score = 34,
        verdict = Verdict.SUSPICIOUS,
        vt = VtSummary(
            malicious = 6,
            suspicious = 1,
            undetected = 60,
            harmless = 0,
            timeout = 0,
            totalEngines = 67,
            reputation = -12L,
            threatLabel = "trojan.android",
            flaggedEngines = listOf("EngineA", "EngineB"),
        ),
        scannedAtMs = 1_700_000_000_000L,
        fileSizeBytes = 1_500_000L,
    )

    @Test
    fun `toPlainText orders findings by severity descending`() {
        val text = ReportFormatter.toPlainText(sampleReport(), isThai = false)
        val critIdx = text.indexOf("Critical finding")
        val lowIdx = text.indexOf("Low finding")
        assertTrue(critIdx in 0 until lowIdx)
        assertTrue(text.contains("VirusTotal: 6/67"))
        assertTrue(text.contains("0123456789abcdef"))
    }

    @Test
    fun `toMarkdown renders structured headings in Thai and English`() {
        val mdEn = ReportFormatter.toMarkdown(sampleReport(), isThai = false)
        assertTrue(mdEn.contains("# APK Guard Security Report"))
        assertTrue(mdEn.contains("**[CRITICAL]** Critical finding"))
        assertTrue(mdEn.contains("Play Store"))

        val mdTh = ReportFormatter.toMarkdown(sampleReport(), isThai = true)
        assertTrue(mdTh.contains("# รายงานตรวจสอบความปลอดภัย APK Guard"))
        assertTrue(mdTh.contains("ความเสี่ยงวิกฤต"))
    }

    @Test
    fun `toJson produces valid deserializable ExportedReport`() {
        val jsonStr = ReportFormatter.toJson(sampleReport())
        val parsed = Json.decodeFromString<ReportFormatter.ExportedReport>(jsonStr)
        assertEquals("Sample App", parsed.appName)
        assertEquals("com.example.sample", parsed.packageName)
        assertEquals(34, parsed.score)
        assertEquals("SUSPICIOUS", parsed.verdict)
        assertEquals(2, parsed.findings.size)
        assertEquals("crit:second", parsed.findings.first().id)
        assertEquals(6, parsed.virusTotal?.malicious)
        assertEquals(1, parsed.permissions.size)
        assertEquals(true, parsed.permissions.first().granted)
    }
}
