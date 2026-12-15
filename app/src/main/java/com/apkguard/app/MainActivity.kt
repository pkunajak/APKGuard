package com.apkguard.app

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.IntentCompat
import com.apkguard.app.ui.ApkGuardApp
import com.apkguard.app.ui.theme.ApkGuardTheme

/**
 * AppCompatActivity (not ComponentActivity) is required for per-app locale
 * switching via AppCompatDelegate.setApplicationLocales.
 */
class MainActivity : AppCompatActivity() {

    private var pendingScanUri by mutableStateOf<Uri?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) {
            pendingScanUri = extractIncomingUri(intent)
        }
        setContent {
            ApkGuardTheme {
                ApkGuardApp(
                    pendingUri = pendingScanUri,
                    onPendingUriConsumed = { pendingScanUri = null },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        extractIncomingUri(intent)?.let { pendingScanUri = it }
    }

    private fun extractIncomingUri(intent: Intent?): Uri? {
        if (intent == null) return null
        return when (intent.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
            else -> null
        }
    }
}
