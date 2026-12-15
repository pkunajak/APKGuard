package com.apkguard.app.ui

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.core.content.FileProvider
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.apkguard.app.ApkGuardApplication
import com.apkguard.app.data.apk.ApkFileParser
import com.apkguard.app.data.apk.SplitApkExtractor
import com.apkguard.app.data.installed.InstalledAppProvider
import com.apkguard.app.data.settings.SettingsRepository
import com.apkguard.app.data.share.ReportShareManager
import com.apkguard.app.data.vt.VirusTotalRepository
import com.apkguard.app.domain.model.ScanStage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Android ViewModel wrapper delegating scan/VT/audit orchestration to [ScanController].
 * Results live in memory only — nothing is persisted, matching the privacy promise.
 */
class ScanViewModel(app: Application) : AndroidViewModel(app) {

    val settingsRepository = SettingsRepository(app)

    private val controller = ScanController(
        scope = viewModelScope,
        apkParser = ApkFileParser(),
        installedProvider = InstalledAppProvider(app),
        vtRepository = VirusTotalRepository(),
        settingsRepository = settingsRepository,
        shareManager = ReportShareManager(app),
        cleanupCaches = {
            ApkGuardApplication.cleanupTemporaryCaches(getApplication<Application>().cacheDir)
        },
    )

    val vtApiKey: StateFlow<String> = controller.vtApiKey
    val scanState: StateFlow<ScanController.ScanState> = controller.scanState
    val vtState: StateFlow<ScanController.VtUiState> = controller.vtState
    val batchAuditState: StateFlow<ScanController.BatchAuditState> = controller.batchAuditState
    val keyTestState: StateFlow<ScanController.KeyTestState> = controller.keyTestState

    val lastScanFile: File? get() = controller.lastScanFile

    // ------------------------------------------------------------ scans

    fun scanApkFile(uri: Uri) {
        if (controller.isScanning()) return
        controller.launchScan {
            try {
                val displayName = queryDisplayName(uri)
                if (displayName != null && !SplitApkExtractor.isSupportedFileName(displayName)) {
                    controller.setError(ScanController.MessageCode.NOT_APK)
                    return@launchScan
                }

                controller.setScanningStage(ScanStage.COPYING)
                val cacheDir = getApplication<Application>().cacheDir
                val scansDir = File(cacheDir, SCANS_DIR).apply { mkdirs() }
                val targetApk = File(scansDir, TEMP_SCAN_FILE)

                val splitEntries = withContext(Dispatchers.IO) {
                    if (displayName != null && SplitApkExtractor.isSplitArchiveName(displayName)) {
                        val bundleFile = File(cacheDir, TEMP_BUNDLE_FILE)
                        try {
                            copyUriToFile(uri, bundleFile)
                            val extracted = SplitApkExtractor.extractBaseApk(bundleFile, targetApk)
                                ?: throw ApkFileParser.ApkParseException("No base APK in archive")
                            extracted.apkEntryCount
                        } finally {
                            bundleFile.delete()
                        }
                    } else {
                        copyUriToFile(uri, targetApk)
                        null
                    }
                }
                controller.executeFileScan(targetApk, splitArchiveEntries = splitEntries)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                controller.setError(ScanController.MessageCode.CORRUPT)
            }
        }
    }

    private fun copyUriToFile(uri: Uri, target: File) {
        getApplication<Application>().contentResolver.openInputStream(uri)?.use { ins ->
            target.outputStream().use { out -> ins.copyTo(out) }
        } ?: throw IllegalStateException("cannot open input stream")
    }

    fun scanInstalledApp(packageName: String) = controller.scanInstalledApp(packageName)

    private fun queryDisplayName(uri: Uri): String? = try {
        getApplication<Application>().contentResolver
            .query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null }
    } catch (_: Exception) {
        null
    }

    // ------------------------------------------------------------ VirusTotal

    fun startVtScan() = controller.startVtScan()
    fun confirmVtUpload() = controller.confirmVtUpload()
    fun dismissVtUpload() = controller.dismissVtUpload()
    fun cancelVtScan() = controller.cancelVtScan()
    fun testVirusTotalApiKey(candidateKey: String) = controller.testVirusTotalApiKey(candidateKey)
    fun clearKeyTestState() = controller.clearKeyTestState()

    // ------------------------------------------------------------ misc

    fun loadInstalledApps(includeSystem: Boolean) = controller.loadInstalledApps(includeSystem)

    fun startSideloadQuickAudit(rows: List<InstalledAppProvider.InstalledAppRow>) =
        controller.startSideloadQuickAudit(rows)

    fun cancelQuickAudit() = controller.cancelQuickAudit()
    fun clearQuickAudit() = controller.clearQuickAudit()

    /**
     * Launches the Android system installer for the last scanned standalone APK.
     * Returns false if redirected to "Install unknown apps" permission settings.
     */
    fun installLastScannedApk(context: Context): Boolean {
        val file = lastScanFile?.takeIf { it.exists() && it.parentFile?.name == SCANS_DIR } ?: return false
        if (!context.packageManager.canRequestPackageInstalls()) {
            val settingsIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}"),
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(settingsIntent)
            return false
        }
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(installIntent)
        return true
    }

    fun openInstalledAppSettings(context: Context, packageName: String) {
        val intent = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:$packageName"),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(intent)
    }

    fun saveVirusTotalApiKey(value: String) = controller.saveVirusTotalApiKey(value)
    fun shareText(isThai: Boolean) = controller.shareText(isThai)
    fun shareImage(isThai: Boolean) = controller.shareImage(isThai)
    fun shareMarkdown(isThai: Boolean) = controller.shareMarkdown(isThai)
    fun shareJson() = controller.shareJson()
    fun cancelScan() = controller.cancelScan()
    fun reset() = controller.reset()

    override fun onCleared() {
        super.onCleared()
        ApkGuardApplication.cleanupTemporaryCaches(getApplication<Application>().cacheDir)
    }

    private companion object {
        const val SCANS_DIR = "scans"
        const val TEMP_SCAN_FILE = "scan_cache.apk"
        const val TEMP_BUNDLE_FILE = "scan_bundle_cache.zip"
    }
}
