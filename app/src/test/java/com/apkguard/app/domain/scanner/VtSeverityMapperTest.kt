package com.apkguard.app.domain.scanner

import com.apkguard.app.domain.model.FindingCategory
import com.apkguard.app.domain.model.Severity
import com.apkguard.app.domain.model.VtSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VtSeverityMapperTest {

    private fun summary(
        malicious: Int = 0,
        suspicious: Int = 0,
        total: Int = 70,
        threatLabel: String? = null,
        flaggedEngines: List<String> = emptyList(),
    ) = VtSummary(
        malicious = malicious,
        suspicious = suspicious,
        undetected = total - malicious - suspicious,
        harmless = 0,
        timeout = 0,
        totalEngines = total,
        reputation = 0L,
        threatLabel = threatLabel,
        flaggedEngines = flaggedEngines,
    )

    @Test
    fun `maps malicious and suspicious counts to expected severities`() {
        assertEquals(Severity.CRITICAL, VtSeverityMapper.severityFor(summary(malicious = 5)))
        assertEquals(Severity.CRITICAL, VtSeverityMapper.severityFor(summary(malicious = 12)))
        assertEquals(Severity.HIGH, VtSeverityMapper.severityFor(summary(malicious = 2)))
        assertEquals(Severity.HIGH, VtSeverityMapper.severityFor(summary(malicious = 4)))
        assertEquals(Severity.MEDIUM, VtSeverityMapper.severityFor(summary(malicious = 1)))
        assertEquals(Severity.MEDIUM, VtSeverityMapper.severityFor(summary(malicious = 0, suspicious = 3)))
        assertEquals(Severity.LOW, VtSeverityMapper.severityFor(summary(malicious = 0, suspicious = 1)))
        assertEquals(Severity.INFO, VtSeverityMapper.severityFor(summary(malicious = 0, suspicious = 0)))
    }

    @Test
    fun `findingFor includes engine names, threat label, and clean fallback`() {
        val bad = VtSeverityMapper.findingFor(
            summary(
                malicious = 6,
                total = 68,
                threatLabel = "trojan.banker",
                flaggedEngines = listOf("Avast", "BitDefender", "ESET"),
            ),
        )
        assertEquals("vt:engines", bad.id)
        assertEquals(FindingCategory.VIRUSTOTAL, bad.category)
        assertEquals(Severity.CRITICAL, bad.severity)
        assertTrue(bad.title.en.contains("6/68"))
        assertTrue(bad.detail.en.contains("Avast, BitDefender, ESET"))
        assertTrue(bad.detail.en.contains("trojan.banker"))

        val clean = VtSeverityMapper.findingFor(summary(malicious = 0, suspicious = 0, total = 70))
        assertEquals(Severity.INFO, clean.severity)
        assertTrue(clean.detail.en.contains("No engine flagged"))
        assertTrue(clean.detail.th.contains("ไม่มีเอนจิน"))
    }
}
