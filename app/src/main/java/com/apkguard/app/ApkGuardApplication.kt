package com.apkguard.app

import android.app.Application
import java.io.File

/**
 * No analytics, no trackers — only sweeps any leftover temporary scan/share
 * cache files from previous sessions before activities start.
 */
class ApkGuardApplication : Application() {

    override fun onCreate() {
        super.onCreate()
        cleanupTemporaryCaches(cacheDir)
    }

    companion object {
        fun cleanupTemporaryCaches(cacheDir: File) {
            runCatching {
                File(cacheDir, "scans").deleteRecursively()
                File(cacheDir, "shared").deleteRecursively()
                File(cacheDir, "scan_cache.apk").delete()
                File(cacheDir, "scan_bundle_cache.zip").delete()
            }
        }
    }
}
