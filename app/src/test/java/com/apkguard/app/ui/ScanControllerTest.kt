package com.apkguard.app.ui

import com.apkguard.app.data.apk.ApkFileParser
import com.apkguard.app.data.installed.InstalledAppProvider
import com.apkguard.app.data.vt.VtException
import com.apkguard.app.domain.model.ApkStructureInfo
import com.apkguard.app.domain.model.AppFlags
import com.apkguard.app.domain.model.AppIdentity
import com.apkguard.app.domain.model.CertificateInfo
import com.apkguard.app.domain.model.InstalledComparison
import com.apkguard.app.domain.model.ManifestSecuritySignals
import com.apkguard.app.domain.model.ScanReport
import com.apkguard.app.domain.model.SignatureInfo
import com.apkguard.app.domain.model.StringsScanResult
import com.apkguard.app.domain.model.Verdict
import com.apkguard.app.domain.model.VtSummary
import com.apkguard.app.ui.ScanController.BatchAuditState
import com.apkguard.app.ui.ScanController.KeyTestState
import com.apkguard.app.ui.ScanController.MessageCode
import com.apkguard.app.ui.ScanController.ScanState
import com.apkguard.app.ui.ScanController.VtErrorCode
import com.apkguard.app.ui.ScanController.VtUiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class ScanControllerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val testScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)

    @After
    fun tearDown() {
        testScope.cancel()
    }

    @Test
    fun `runFileScan publishes report and flags cert mismatch against installed app`() = runBlocking {
        val apkFile = tempFolder.newFile("sample.apk").apply { writeText("apk") }
        val parser = FakeApkParser(
            manifest = ApkFileParser.ManifestInfo(
                packageName = "com.bank.app",
                label = "Bank",
                versionName = "1.0",
                versionCode = 1L,
                minSdk = 26,
                targetSdk = 34,
                permissions = listOf("android.permission.INTERNET"),
                security = ManifestSecuritySignals(hasLauncherActivity = true),
            ),
            signature = SignatureInfo(
                hasV1 = false,
                hasV2 = true,
                hasV3 = false,
                certificates = listOf(
                    CertificateInfo("CN=Fake", "CN=Fake", null, Long.MAX_VALUE, isDebug = false, sha256 = "fake_hash"),
                ),
            ),
        )
        val installed = FakeInstalledApps(
            comparison = InstalledComparison(1L, "1.0", setOf("real_hash")),
        )
        val controller = createController(apkParser = parser, installedProvider = installed)

        controller.runFileScan(apkFile)

        val done = controller.scanState.value as ScanState.Done
        assertEquals("com.bank.app", done.report.identity.packageName)
        assertEquals(apkFile, controller.lastScanFile)
        assertTrue(done.report.findings.any { it.id == "sig:cert_mismatch_installed" })
    }

    @Test
    fun `runFileScan maps ApkParseException to CORRUPT error`() = runBlocking {
        val apkFile = tempFolder.newFile("corrupt.apk")
        val parser = FakeApkParser(manifestError = ApkFileParser.ApkParseException("bad"))
        val controller = createController(apkParser = parser)

        controller.runFileScan(apkFile)

        assertEquals(ScanState.Error(MessageCode.CORRUPT), controller.scanState.value)
    }

    @Test
    fun `scanInstalledApp handles found app and missing app`() = runBlocking {
        val deep = InstalledAppProvider.DeepInfo(
            identity = AppIdentity("Notes", "com.example.notes", "1.0", 1L, 26, 34, "com.android.vending", 100L, true),
            permissions = listOf("android.permission.INTERNET"),
            grantedPermissions = setOf("android.permission.INTERNET"),
            signature = SignatureInfo(true, true, false, emptyList()),
            flags = AppFlags(debuggable = false, allowBackup = false),
            declaresAccessibilityService = false,
            declaresNotificationListenerService = false,
            isSystemApp = false,
            apkFile = null,
        )
        val controller = createController(installedProvider = FakeInstalledApps(deepMap = mapOf("com.example.notes" to deep)))

        controller.scanInstalledApp("com.example.notes")
        val done = controller.scanState.value as ScanState.Done
        assertEquals(Verdict.SAFE, done.report.verdict)

        controller.scanInstalledApp("com.missing.app")
        assertEquals(ScanState.Error(MessageCode.NOT_FOUND), controller.scanState.value)
    }

    @Test
    fun `startVtScan updates report on hash hit and requests upload consent on miss`() = runBlocking {
        val apkFile = tempFolder.newFile("vt.apk").apply { writeText("bytes") }
        val vtSummary = VtSummary(
            malicious = 8,
            suspicious = 0,
            undetected = 60,
            harmless = 0,
            timeout = 0,
            totalEngines = 68,
            reputation = -20,
            threatLabel = "trojan",
            flaggedEngines = listOf("AV1", "AV2"),
        )
        val vt = FakeVirusTotal(hashResult = vtSummary)
        val controller = createController(vtRepository = vt)
        controller.runFileScan(apkFile)

        controller.startVtScan("my-key")
        assertTrue(controller.vtState.value is VtUiState.Done)
        val updated = (controller.scanState.value as ScanState.Done).report
        assertEquals(vtSummary, updated.vt)
        assertTrue(updated.findings.any { it.id == "vt:engines" })

        // Now test hash miss -> upload consent -> upload
        val vtUpload = FakeVirusTotal(hashResult = null, uploadResult = vtSummary)
        val uploadController = createController(vtRepository = vtUpload)
        uploadController.runFileScan(apkFile)

        uploadController.startVtScan("my-key")
        assertEquals(VtUiState.AwaitingUploadConsent, uploadController.vtState.value)

        uploadController.confirmVtUpload("my-key")
        assertTrue(uploadController.vtState.value is VtUiState.Done)
    }

    @Test
    fun `startVtScan and testVirusTotalApiKey map VT errors accurately`() = runBlocking {
        val apkFile = tempFolder.newFile("err.apk").apply { writeText("bytes") }
        val vt = FakeVirusTotal(error = VtException.InvalidKey())
        val controller = createController(vtRepository = vt)
        controller.runFileScan(apkFile)

        controller.startVtScan("bad-key")
        assertEquals(VtUiState.Error(VtErrorCode.INVALID_KEY), controller.vtState.value)

        controller.testVirusTotalApiKey("bad-key")
        assertEquals(KeyTestState.Failed(VtErrorCode.INVALID_KEY), controller.keyTestState.value)

        val okController = createController(vtRepository = FakeVirusTotal())
        okController.testVirusTotalApiKey("good-key")
        assertEquals(KeyTestState.Valid, okController.keyTestState.value)
    }

    @Test
    fun `startSideloadQuickAudit produces sorted audit results`() = runBlocking {
        val safeApp = InstalledAppProvider.DeepInfo(
            identity = AppIdentity("Safe", "com.safe", "1.0", 1L, 26, 34, null, 1L, true),
            permissions = emptyList(),
            grantedPermissions = emptySet(),
            signature = SignatureInfo(true, true, false, emptyList()),
            flags = AppFlags(false, false),
            declaresAccessibilityService = false,
            declaresNotificationListenerService = false,
            isSystemApp = false,
            apkFile = null,
        )
        val riskyApp = safeApp.copy(
            identity = safeApp.identity.copy(appName = "Risky", packageName = "com.risky"),
            permissions = listOf("android.permission.READ_SMS"),
            declaresAccessibilityService = true,
        )
        val rows = listOf(
            InstalledAppProvider.InstalledAppRow("com.safe", "Safe", false, null, "1.0", 1L),
            InstalledAppProvider.InstalledAppRow("com.risky", "Risky", false, null, "1.0", 2L),
        )
        val controller = createController(
            installedProvider = FakeInstalledApps(
                deepMap = mapOf("com.safe" to safeApp, "com.risky" to riskyApp),
            ),
        )

        controller.startSideloadQuickAudit(rows)
        val done = controller.batchAuditState.value as BatchAuditState.Done
        assertEquals(2, done.results.size)
        assertEquals("com.risky", done.results.first().packageName)
        assertTrue(done.results.first().score > done.results.last().score)
    }

    @Test
    fun `reset clears state, lastScanFile, and triggers cache cleanup`() = runBlocking {
        val apkFile = tempFolder.newFile("reset.apk").apply { writeText("bytes") }
        var cleaned = 0
        val controller = createController(cleanupCaches = { cleaned++ })
        controller.runFileScan(apkFile)
        assertEquals(apkFile, controller.lastScanFile)

        controller.reset()
        assertEquals(ScanState.Idle, controller.scanState.value)
        assertEquals(VtUiState.Idle, controller.vtState.value)
        assertNull(controller.lastScanFile)
        assertEquals(1, cleaned)
    }

    @Test
    fun `saveVirusTotalApiKey updates SettingsGateway`() = runBlocking {
        val settings = FakeSettings()
        val controller = createController(settingsRepository = settings)
        controller.saveVirusTotalApiKey("abc123")
        assertEquals("abc123", settings.virusTotalApiKey.first())
    }

    // ---------------------------------------------------------------- fakes

    private fun createController(
        apkParser: ApkParserGateway = FakeApkParser(),
        installedProvider: InstalledAppsGateway = FakeInstalledApps(),
        vtRepository: VirusTotalGateway = FakeVirusTotal(),
        settingsRepository: SettingsGateway = FakeSettings(),
        shareManager: ReportShareGateway = FakeShare(),
        cleanupCaches: () -> Unit = {},
    ) = ScanController(
        scope = testScope,
        apkParser = apkParser,
        installedProvider = installedProvider,
        vtRepository = vtRepository,
        settingsRepository = settingsRepository,
        shareManager = shareManager,
        cleanupCaches = cleanupCaches,
        ioDispatcher = Dispatchers.Unconfined,
    )

    private class FakeApkParser(
        private val manifest: ApkFileParser.ManifestInfo = ApkFileParser.ManifestInfo(
            packageName = "com.example.app",
            label = "Example",
            versionName = "1.0",
            versionCode = 1L,
            minSdk = 26,
            targetSdk = 34,
            permissions = emptyList(),
            security = ManifestSecuritySignals(hasLauncherActivity = true),
        ),
        private val manifestError: Exception? = null,
        private val signature: SignatureInfo = SignatureInfo(true, true, false, emptyList()),
    ) : ApkParserGateway {
        override fun parseManifest(file: File): ApkFileParser.ManifestInfo {
            manifestError?.let { throw it }
            return manifest
        }
        override fun parseManifestSecurity(file: File) = manifest.security
        override fun readSignature(file: File) = signature
        override fun scanStrings(file: File, perEntryBudgetBytes: Long, totalBudgetBytes: Long) =
            StringsScanResult(emptyList(), emptyList(), emptyList())
        override fun countDexFiles(file: File) = 1
        override fun inspectStructure(file: File) = ApkStructureInfo()
        override fun sha256(file: File) = "deadbeef"
    }

    private class FakeInstalledApps(
        private val deepMap: Map<String, InstalledAppProvider.DeepInfo> = emptyMap(),
        private val comparison: InstalledComparison? = null,
    ) : InstalledAppsGateway {
        override fun list(includeSystem: Boolean) = emptyList<InstalledAppProvider.InstalledAppRow>()
        override fun deepInfo(packageName: String) = deepMap[packageName]
        override fun installedComparison(packageName: String) = comparison
    }

    private class FakeVirusTotal(
        private val hashResult: VtSummary? = null,
        private val uploadResult: VtSummary? = null,
        private val error: Exception? = null,
    ) : VirusTotalGateway {
        override suspend fun verifyApiKey(apiKey: String) {
            error?.let { throw it }
        }
        override suspend fun lookupByHash(sha256: String, apiKey: String): VtSummary? {
            error?.let { throw it }
            return hashResult
        }
        override suspend fun uploadAndScan(file: File, sha256: String, apiKey: String): VtSummary? {
            error?.let { throw it }
            return uploadResult
        }
    }

    private class FakeSettings : SettingsGateway {
        private val state = MutableStateFlow("")
        override val virusTotalApiKey: Flow<String> = state
        override suspend fun setVirusTotalApiKey(value: String) {
            state.value = value.trim()
        }
    }

    private class FakeShare : ReportShareGateway {
        override fun shareText(report: ScanReport, isThai: Boolean) = Unit
        override fun shareImage(report: ScanReport, isThai: Boolean) = Unit
        override fun shareMarkdown(report: ScanReport, isThai: Boolean) = Unit
        override fun shareJson(report: ScanReport) = Unit
    }
}
