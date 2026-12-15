package com.apkguard.app.ui

import com.apkguard.app.data.apk.ApkFileParser
import com.apkguard.app.data.installed.InstalledAppProvider
import com.apkguard.app.domain.model.ApkStructureInfo
import com.apkguard.app.domain.model.InstalledComparison
import com.apkguard.app.domain.model.ManifestSecuritySignals
import com.apkguard.app.domain.model.ScanReport
import com.apkguard.app.domain.model.SignatureInfo
import com.apkguard.app.domain.model.StringsScanResult
import com.apkguard.app.domain.model.VtSummary
import kotlinx.coroutines.flow.Flow
import java.io.File

interface ApkParserGateway {
    fun parseManifest(file: File): ApkFileParser.ManifestInfo
    fun parseManifestSecurity(file: File): ManifestSecuritySignals?
    fun readSignature(file: File): SignatureInfo
    fun scanStrings(
        file: File,
        perEntryBudgetBytes: Long = 8L * 1024 * 1024,
        totalBudgetBytes: Long = 24L * 1024 * 1024,
    ): StringsScanResult
    fun countDexFiles(file: File): Int?
    fun inspectStructure(file: File): ApkStructureInfo
    fun sha256(file: File): String?
}

interface InstalledAppsGateway {
    fun list(includeSystem: Boolean): List<InstalledAppProvider.InstalledAppRow>
    fun deepInfo(packageName: String): InstalledAppProvider.DeepInfo?
    fun installedComparison(packageName: String): InstalledComparison?
}

interface VirusTotalGateway {
    suspend fun verifyApiKey(apiKey: String)
    suspend fun lookupByHash(sha256: String, apiKey: String): VtSummary?
    suspend fun uploadAndScan(file: File, sha256: String, apiKey: String): VtSummary?
}

interface SettingsGateway {
    val virusTotalApiKey: Flow<String>
    suspend fun setVirusTotalApiKey(value: String)
}

interface ReportShareGateway {
    fun shareText(report: ScanReport, isThai: Boolean)
    fun shareImage(report: ScanReport, isThai: Boolean)
    fun shareMarkdown(report: ScanReport, isThai: Boolean)
    fun shareJson(report: ScanReport)
}
