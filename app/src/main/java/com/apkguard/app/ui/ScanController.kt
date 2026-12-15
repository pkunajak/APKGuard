package com.apkguard.app.ui

import com.apkguard.app.data.apk.ApkFileParser
import com.apkguard.app.domain.model.ApkStructureInfo
import com.apkguard.app.domain.model.AppFlags
import com.apkguard.app.domain.model.AppIdentity
import com.apkguard.app.domain.model.Finding
import com.apkguard.app.domain.model.ManifestSecuritySignals
import com.apkguard.app.domain.model.PermissionInfo
import com.apkguard.app.domain.model.ScanReport
import com.apkguard.app.domain.model.ScanStage
import com.apkguard.app.domain.model.SignatureInfo
import com.apkguard.app.domain.model.StringsScanResult
import com.apkguard.app.domain.model.Verdict
import com.apkguard.app.domain.model.VtSummary
import com.apkguard.app.domain.scanner.ApkStaticAnalyzer
import com.apkguard.app.domain.scanner.PermissionRiskCatalog
import com.apkguard.app.domain.scanner.ScoringEngine
import com.apkguard.app.domain.scanner.VtSeverityMapper
import com.apkguard.app.data.installed.InstalledAppProvider
import com.apkguard.app.data.vt.VtException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Pure Kotlin state-and-orchestration controller backing [ScanViewModel].
 * All Android dependencies are hidden behind gateways so every state transition
 * can be unit-tested on the JVM.
 */
class ScanController(
    private val scope: CoroutineScope,
    private val apkParser: ApkParserGateway,
    private val installedProvider: InstalledAppsGateway,
    private val vtRepository: VirusTotalGateway,
    private val settingsRepository: SettingsGateway,
    private val shareManager: ReportShareGateway,
    private val cleanupCaches: () -> Unit = {},
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {

    sealed interface ScanState {
        data object Idle : ScanState
        data class Scanning(val stage: ScanStage) : ScanState
        data class Error(val code: MessageCode) : ScanState
        data class Done(val report: ScanReport) : ScanState
    }

    enum class MessageCode { NOT_APK, CORRUPT, NOT_FOUND, GENERIC }

    sealed interface VtUiState {
        data object Idle : VtUiState
        data object Running : VtUiState
        data object AwaitingUploadConsent : VtUiState
        data class Done(val summary: VtSummary) : VtUiState
        data class Error(val code: VtErrorCode) : VtUiState
    }

    enum class VtErrorCode { RATE_LIMIT, INVALID_KEY, NETWORK, TOO_LARGE, PROCESSING, CANNOT_UPLOAD }

    data class QuickAuditItem(
        val packageName: String,
        val label: String,
        val score: Int,
        val verdict: Verdict,
    )

    sealed interface BatchAuditState {
        data object Idle : BatchAuditState
        data class Running(
            val completed: Int,
            val total: Int,
            val results: List<QuickAuditItem>,
        ) : BatchAuditState
        data class Done(val results: List<QuickAuditItem>) : BatchAuditState
    }

    sealed interface KeyTestState {
        data object Idle : KeyTestState
        data object Testing : KeyTestState
        data object Valid : KeyTestState
        data class Failed(val code: VtErrorCode) : KeyTestState
    }

    val vtApiKey: StateFlow<String> = settingsRepository.virusTotalApiKey
        .stateIn(scope, SharingStarted.WhileSubscribed(5_000), "")

    private val _scanState = MutableStateFlow<ScanState>(ScanState.Idle)
    val scanState: StateFlow<ScanState> = _scanState.asStateFlow()

    private val _vtState = MutableStateFlow<VtUiState>(VtUiState.Idle)
    val vtState: StateFlow<VtUiState> = _vtState.asStateFlow()

    private val _batchAuditState = MutableStateFlow<BatchAuditState>(BatchAuditState.Idle)
    val batchAuditState: StateFlow<BatchAuditState> = _batchAuditState.asStateFlow()

    private val _keyTestState = MutableStateFlow<KeyTestState>(KeyTestState.Idle)
    val keyTestState: StateFlow<KeyTestState> = _keyTestState.asStateFlow()

    private var scanJob: Job? = null
    private var auditJob: Job? = null
    private var vtJob: Job? = null
    private var keyTestJob: Job? = null

    var lastScanFile: File? = null
        private set

    fun isScanning(): Boolean = _scanState.value is ScanState.Scanning

    fun setScanningStage(stage: ScanStage) {
        _scanState.value = ScanState.Scanning(stage)
    }

    fun setError(code: MessageCode) {
        _scanState.value = ScanState.Error(code)
    }

    fun launchScan(block: suspend () -> Unit) {
        if (_scanState.value is ScanState.Scanning) return
        scanJob?.cancel()
        scanJob = scope.launch { block() }
    }

    fun runFileScan(file: File, splitArchiveEntries: Int? = null) {
        if (_scanState.value is ScanState.Scanning) return
        scanJob?.cancel()
        scanJob = scope.launch {
            executeFileScan(file, splitArchiveEntries)
        }
    }

    suspend fun executeFileScan(file: File, splitArchiveEntries: Int? = null) {
        try {
            withContext(ioDispatcher) {
                _scanState.value = ScanState.Scanning(ScanStage.PARSING)
                val manifest = apkParser.parseManifest(file)
                val sec = manifest.security

                _scanState.value = ScanState.Scanning(ScanStage.PERMISSIONS)
                val permissions = PermissionRiskCatalog.toPermissionInfos(manifest.permissions)

                _scanState.value = ScanState.Scanning(ScanStage.SIGNATURE)
                val signature = apkParser.readSignature(file)

                _scanState.value = ScanState.Scanning(ScanStage.STRINGS)
                val strings = apkParser.scanStrings(file)
                val dexCount = apkParser.countDexFiles(file)
                val structure = apkParser.inspectStructure(file)
                val sha256 = apkParser.sha256(file)
                val installedComparison = manifest.packageName?.let {
                    installedProvider.installedComparison(it)
                }

                _scanState.value = ScanState.Scanning(ScanStage.FINALIZING)
                val identity = AppIdentity(
                    appName = manifest.label ?: manifest.packageName,
                    packageName = manifest.packageName,
                    versionName = manifest.versionName,
                    versionCode = manifest.versionCode,
                    minSdk = manifest.minSdk,
                    targetSdk = manifest.targetSdk,
                    installerPackage = null,
                    firstInstallTimeMs = null,
                    isInstalledApp = false,
                )
                val appFlags = sec?.let {
                    AppFlags(
                        debuggable = it.debuggable,
                        allowBackup = it.allowBackup,
                        usesCleartextTraffic = it.usesCleartextTraffic,
                    )
                }
                val findings = ApkStaticAnalyzer.analyze(
                    ApkStaticAnalyzer.Input(
                        identity = identity,
                        permissions = permissions,
                        signature = signature,
                        strings = strings,
                        dexCount = dexCount,
                        appFlags = appFlags,
                        declaresAccessibilityService = sec?.declaresAccessibilityService == true,
                        declaresNotificationListenerService = sec?.declaresNotificationListenerService == true,
                        declaresDeviceAdminReceiver = sec?.declaresDeviceAdminReceiver == true,
                        declaresVpnService = sec?.declaresVpnService == true,
                        hasLauncherActivity = sec?.hasLauncherActivity,
                        unprotectedExportedComponents = sec?.unprotectedExportedComponents.orEmpty(),
                        structure = structure,
                        installedComparison = installedComparison,
                        splitArchiveEntries = splitArchiveEntries,
                    ),
                )
                publishReport(
                    identity = identity,
                    sha256 = sha256,
                    permissions = permissions,
                    signature = signature,
                    strings = strings,
                    dexCount = dexCount,
                    findings = findings,
                    structure = structure,
                    fileSizeBytes = file.takeIf { it.exists() }?.length(),
                )
                lastScanFile = file
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: ApkFileParser.ApkParseException) {
            _scanState.value = ScanState.Error(MessageCode.CORRUPT)
        } catch (_: Exception) {
            _scanState.value = ScanState.Error(MessageCode.GENERIC)
        }
    }

    fun scanInstalledApp(packageName: String) {
        if (_scanState.value is ScanState.Scanning) return
        scanJob?.cancel()
        scanJob = scope.launch {
            try {
                _scanState.value = ScanState.Scanning(ScanStage.PARSING)
                withContext(ioDispatcher) {
                    val deep = installedProvider.deepInfo(packageName) ?: throw NotFound()

                    _scanState.value = ScanState.Scanning(ScanStage.PERMISSIONS)
                    val grantedMap = deep.permissions.associateWith { it in deep.grantedPermissions }
                    val permissions = PermissionRiskCatalog.toPermissionInfos(deep.permissions, grantedMap)

                    var strings: StringsScanResult? = null
                    var dexCount: Int? = null
                    var sha256: String? = null
                    var structure: ApkStructureInfo? = null
                    var manifestSec: ManifestSecuritySignals? = null
                    val apkFile = deep.apkFile
                    if (apkFile != null) {
                        _scanState.value = ScanState.Scanning(ScanStage.STRINGS)
                        strings = apkParser.scanStrings(apkFile)
                        dexCount = apkParser.countDexFiles(apkFile)
                        sha256 = apkParser.sha256(apkFile)
                        structure = apkParser.inspectStructure(apkFile)
                        manifestSec = apkParser.parseManifestSecurity(apkFile)
                    }

                    val mergedFlags = deep.flags.copy(
                        usesCleartextTraffic = manifestSec?.usesCleartextTraffic,
                    )
                    _scanState.value = ScanState.Scanning(ScanStage.FINALIZING)
                    val findings = ApkStaticAnalyzer.analyze(
                        ApkStaticAnalyzer.Input(
                            identity = deep.identity,
                            permissions = permissions,
                            signature = deep.signature,
                            strings = strings,
                            dexCount = dexCount,
                            appFlags = mergedFlags,
                            declaresAccessibilityService = deep.declaresAccessibilityService ||
                                (manifestSec?.declaresAccessibilityService == true),
                            declaresNotificationListenerService = deep.declaresNotificationListenerService ||
                                (manifestSec?.declaresNotificationListenerService == true),
                            declaresDeviceAdminReceiver = manifestSec?.declaresDeviceAdminReceiver == true,
                            declaresVpnService = manifestSec?.declaresVpnService == true,
                            hasLauncherActivity = manifestSec?.hasLauncherActivity,
                            unprotectedExportedComponents = manifestSec?.unprotectedExportedComponents.orEmpty(),
                            structure = structure,
                            isSystemApp = deep.isSystemApp,
                        ),
                    )
                    publishReport(
                        identity = deep.identity,
                        sha256 = sha256,
                        permissions = permissions,
                        signature = deep.signature,
                        strings = strings,
                        dexCount = dexCount,
                        findings = findings,
                        structure = structure,
                        fileSizeBytes = apkFile?.length(),
                    )
                    lastScanFile = apkFile
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: NotFound) {
                _scanState.value = ScanState.Error(MessageCode.NOT_FOUND)
            } catch (_: Exception) {
                _scanState.value = ScanState.Error(MessageCode.GENERIC)
            }
        }
    }

    private fun publishReport(
        identity: AppIdentity,
        sha256: String?,
        permissions: List<PermissionInfo>,
        signature: SignatureInfo?,
        strings: StringsScanResult?,
        dexCount: Int?,
        findings: List<Finding>,
        structure: ApkStructureInfo? = null,
        fileSizeBytes: Long? = null,
    ) {
        val score = ScoringEngine.score(findings)
        _vtState.value = VtUiState.Idle
        _scanState.value = ScanState.Done(
            ScanReport(
                identity = identity,
                sha256 = sha256,
                permissions = permissions,
                signature = signature,
                stringsScan = strings,
                dexCount = dexCount,
                findings = findings,
                score = score,
                verdict = ScoringEngine.verdict(score),
                vt = null,
                scannedAtMs = System.currentTimeMillis(),
                structure = structure,
                fileSizeBytes = fileSizeBytes,
            ),
        )
    }

    private class NotFound : Exception()

    // ------------------------------------------------------------ VirusTotal

    fun startVtScan(explicitApiKey: String? = null) {
        val report = (_scanState.value as? ScanState.Done)?.report ?: return
        val apiKey = explicitApiKey ?: vtApiKey.value
        if (apiKey.isBlank() || _vtState.value is VtUiState.Running) return

        vtJob?.cancel()
        vtJob = scope.launch {
            _vtState.value = VtUiState.Running
            try {
                val summary = report.sha256?.let { sha ->
                    withContext(ioDispatcher) { vtRepository.lookupByHash(sha, apiKey) }
                }
                when {
                    summary != null -> applyVtResult(summary)
                    lastScanFile?.exists() == true -> _vtState.value = VtUiState.AwaitingUploadConsent
                    else -> _vtState.value = VtUiState.Error(VtErrorCode.CANNOT_UPLOAD)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VtException) {
                _vtState.value = VtUiState.Error(e.toErrorCode())
            } catch (_: Exception) {
                _vtState.value = VtUiState.Error(VtErrorCode.NETWORK)
            }
        }
    }

    fun confirmVtUpload(explicitApiKey: String? = null) {
        val report = (_scanState.value as? ScanState.Done)?.report ?: return
        val apiKey = explicitApiKey ?: vtApiKey.value
        val file = lastScanFile?.takeIf { it.exists() }
        val sha256 = report.sha256
        if (apiKey.isBlank() || _vtState.value is VtUiState.Running) return
        if (file == null || sha256 == null) {
            _vtState.value = VtUiState.Error(VtErrorCode.CANNOT_UPLOAD)
            return
        }

        vtJob?.cancel()
        vtJob = scope.launch {
            _vtState.value = VtUiState.Running
            try {
                val summary = withContext(ioDispatcher) {
                    vtRepository.uploadAndScan(file, sha256, apiKey)
                }
                if (summary != null) applyVtResult(summary)
                else _vtState.value = VtUiState.Error(VtErrorCode.PROCESSING)
            } catch (e: CancellationException) {
                throw e
            } catch (e: VtException) {
                _vtState.value = VtUiState.Error(e.toErrorCode())
            } catch (_: Exception) {
                _vtState.value = VtUiState.Error(VtErrorCode.NETWORK)
            }
        }
    }

    fun dismissVtUpload() {
        if (_vtState.value is VtUiState.AwaitingUploadConsent) _vtState.value = VtUiState.Idle
    }

    fun cancelVtScan() {
        vtJob?.cancel()
        vtJob = null
        _vtState.value = VtUiState.Idle
    }

    fun testVirusTotalApiKey(candidateKey: String) {
        val trimmed = candidateKey.trim()
        if (trimmed.isBlank()) return
        keyTestJob?.cancel()
        keyTestJob = scope.launch {
            _keyTestState.value = KeyTestState.Testing
            try {
                withContext(ioDispatcher) { vtRepository.verifyApiKey(trimmed) }
                _keyTestState.value = KeyTestState.Valid
            } catch (e: CancellationException) {
                throw e
            } catch (e: VtException) {
                _keyTestState.value = KeyTestState.Failed(e.toErrorCode())
            } catch (_: Exception) {
                _keyTestState.value = KeyTestState.Failed(VtErrorCode.NETWORK)
            }
        }
    }

    fun clearKeyTestState() {
        keyTestJob?.cancel()
        keyTestJob = null
        _keyTestState.value = KeyTestState.Idle
    }

    private fun applyVtResult(summary: VtSummary) {
        val done = _scanState.value as? ScanState.Done ?: return
        val vtFinding = VtSeverityMapper.findingFor(summary)
        val findings = done.report.findings.filterNot { it.id == vtFinding.id } + vtFinding
        val score = ScoringEngine.score(findings)
        _scanState.value = ScanState.Done(
            done.report.copy(
                findings = findings,
                score = score,
                verdict = ScoringEngine.verdict(score),
                vt = summary,
            ),
        )
        _vtState.value = VtUiState.Done(summary)
    }

    private fun VtException.toErrorCode(): VtErrorCode = when (this) {
        is VtException.RateLimited -> VtErrorCode.RATE_LIMIT
        is VtException.InvalidKey -> VtErrorCode.INVALID_KEY
        is VtException.TooLarge -> VtErrorCode.TOO_LARGE
        is VtException.Processing -> VtErrorCode.PROCESSING
        else -> VtErrorCode.NETWORK
    }

    // ------------------------------------------------------------ misc

    fun loadInstalledApps(includeSystem: Boolean) = flow {
        emit(withContext(ioDispatcher) { installedProvider.list(includeSystem) })
    }

    fun startSideloadQuickAudit(rows: List<InstalledAppProvider.InstalledAppRow>) {
        if (rows.isEmpty()) return
        auditJob?.cancel()
        auditJob = scope.launch {
            val total = rows.size
            val results = mutableListOf<QuickAuditItem>()
            _batchAuditState.value = BatchAuditState.Running(0, total, emptyList())
            try {
                withContext(ioDispatcher) {
                    rows.forEachIndexed { idx, row ->
                        val deep = installedProvider.deepInfo(row.packageName)
                        if (deep != null) {
                            val grantedMap = deep.permissions.associateWith { it in deep.grantedPermissions }
                            val perms = PermissionRiskCatalog.toPermissionInfos(deep.permissions, grantedMap)
                            val findings = ApkStaticAnalyzer.analyze(
                                ApkStaticAnalyzer.Input(
                                    identity = deep.identity,
                                    permissions = perms,
                                    signature = deep.signature,
                                    appFlags = deep.flags,
                                    declaresAccessibilityService = deep.declaresAccessibilityService,
                                    declaresNotificationListenerService = deep.declaresNotificationListenerService,
                                    isSystemApp = deep.isSystemApp,
                                ),
                            )
                            val score = ScoringEngine.score(findings)
                            results += QuickAuditItem(
                                packageName = row.packageName,
                                label = row.label,
                                score = score,
                                verdict = ScoringEngine.verdict(score),
                            )
                        }
                        _batchAuditState.value = BatchAuditState.Running(idx + 1, total, results.toList())
                    }
                }
                _batchAuditState.value = BatchAuditState.Done(results.sortedByDescending { it.score })
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                _batchAuditState.value = BatchAuditState.Done(results.sortedByDescending { it.score })
            }
        }
    }

    fun cancelQuickAudit() {
        auditJob?.cancel()
        auditJob = null
        _batchAuditState.value = BatchAuditState.Idle
    }

    fun clearQuickAudit() {
        cancelQuickAudit()
    }

    fun saveVirusTotalApiKey(value: String) {
        scope.launch { settingsRepository.setVirusTotalApiKey(value) }
    }

    fun shareText(isThai: Boolean) {
        val report = (_scanState.value as? ScanState.Done)?.report ?: return
        shareManager.shareText(report, isThai)
    }

    fun shareImage(isThai: Boolean) {
        val report = (_scanState.value as? ScanState.Done)?.report ?: return
        shareManager.shareImage(report, isThai)
    }

    fun shareMarkdown(isThai: Boolean) {
        val report = (_scanState.value as? ScanState.Done)?.report ?: return
        shareManager.shareMarkdown(report, isThai)
    }

    fun shareJson() {
        val report = (_scanState.value as? ScanState.Done)?.report ?: return
        shareManager.shareJson(report)
    }

    fun cancelScan() {
        reset()
    }

    fun reset() {
        scanJob?.cancel()
        scanJob = null
        vtJob?.cancel()
        vtJob = null
        lastScanFile = null
        cleanupCaches()
        _scanState.value = ScanState.Idle
        _vtState.value = VtUiState.Idle
    }
}
