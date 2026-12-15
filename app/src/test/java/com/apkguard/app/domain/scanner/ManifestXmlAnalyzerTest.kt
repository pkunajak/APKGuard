package com.apkguard.app.domain.scanner

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ManifestXmlAnalyzerTest {

    @Test
    fun `detects debuggable, allowBackup, cleartext, and special services`() {
        val xml = """
            <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.spy">
              <application
                  android:debuggable="true"
                  android:allowBackup="true"
                  android:usesCleartextTraffic="true">
                <service android:name=".AccService" android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE">
                  <intent-filter>
                    <action android:name="android.accessibilityservice.AccessibilityService" />
                  </intent-filter>
                </service>
                <service android:name=".NotifService" android:permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE">
                  <intent-filter>
                    <action android:name="android.service.notification.NotificationListenerService" />
                  </intent-filter>
                </service>
                <service android:name=".VpnTunnel" android:permission="android.permission.BIND_VPN_SERVICE">
                  <intent-filter>
                    <action android:name="android.net.VpnService" />
                  </intent-filter>
                </service>
                <receiver android:name=".AdminReceiver" android:permission="android.permission.BIND_DEVICE_ADMIN">
                  <intent-filter>
                    <action android:name="android.app.action.DEVICE_ADMIN_ENABLED" />
                  </intent-filter>
                </receiver>
              </application>
            </manifest>
        """.trimIndent()

        val signals = ManifestXmlAnalyzer.parse(xml)
        assertEquals(true, signals.debuggable)
        assertEquals(true, signals.allowBackup)
        assertEquals(true, signals.usesCleartextTraffic)
        assertTrue(signals.declaresAccessibilityService)
        assertTrue(signals.declaresNotificationListenerService)
        assertTrue(signals.declaresVpnService)
        assertTrue(signals.declaresDeviceAdminReceiver)
        assertEquals(false, signals.hasLauncherActivity)
        assertTrue(signals.unprotectedExportedComponents.isEmpty())
    }

    @Test
    fun `detects launcher activity and unprotected exported components only`() {
        val xml = """
            <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
              <application android:debuggable="false" android:allowBackup="false">
                <activity android:name=".MainActivity" android:exported="true">
                  <intent-filter>
                    <action android:name="android.intent.action.MAIN" />
                    <category android:name="android.intent.category.LAUNCHER" />
                  </intent-filter>
                </activity>
                <service android:name=".OpenService" android:exported="true" />
                <service android:name=".ProtectedService" android:exported="true" android:permission="com.example.PERM" />
                <provider android:name=".OpenProvider" android:exported="true" />
                <provider android:name=".SafeProvider" android:exported="true" android:readPermission="com.example.READ" />
              </application>
            </manifest>
        """.trimIndent()

        val signals = ManifestXmlAnalyzer.parse(xml)
        assertEquals(false, signals.debuggable)
        assertEquals(false, signals.allowBackup)
        assertEquals(true, signals.hasLauncherActivity)
        assertEquals(listOf(".OpenService", ".OpenProvider"), signals.unprotectedExportedComponents)
    }

    @Test
    fun `handles malformed or empty xml gracefully`() {
        val empty = ManifestXmlAnalyzer.parse(null)
        assertFalse(empty.declaresAccessibilityService)
        assertEquals(null, empty.hasLauncherActivity)

        val broken = ManifestXmlAnalyzer.parse("<manifest><broken")
        assertFalse(broken.declaresVpnService)
        assertEquals(null, broken.debuggable)
    }
}
