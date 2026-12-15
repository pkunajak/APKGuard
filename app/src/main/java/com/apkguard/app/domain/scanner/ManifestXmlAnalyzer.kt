package com.apkguard.app.domain.scanner

import com.apkguard.app.domain.model.ManifestSecuritySignals
import org.w3c.dom.Element
import org.w3c.dom.Node
import org.xml.sax.InputSource
import java.io.StringReader
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Parses decoded AndroidManifest.xml text to surface flags, special services,
 * launcher visibility, and unprotected exported components before installation.
 * Pure Kotlin/JVM — unit-testable without Android dependencies.
 */
object ManifestXmlAnalyzer {

    private const val ACTION_ACCESSIBILITY = "android.accessibilityservice.AccessibilityService"
    private const val ACTION_NOTIFICATION_LISTENER = "android.service.notification.NotificationListenerService"
    private const val ACTION_DEVICE_ADMIN = "android.app.action.DEVICE_ADMIN_ENABLED"
    private const val ACTION_VPN = "android.net.VpnService"
    private const val ACTION_MAIN = "android.intent.action.MAIN"
    private const val CATEGORY_LAUNCHER = "android.intent.category.LAUNCHER"
    private const val CATEGORY_LEANBACK_LAUNCHER = "android.intent.category.LEANBACK_LAUNCHER"

    private const val PERM_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
    private const val PERM_NOTIFICATION_LISTENER = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
    private const val PERM_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
    private const val PERM_VPN = "android.permission.BIND_VPN_SERVICE"

    fun parse(manifestXml: String?): ManifestSecuritySignals {
        if (manifestXml.isNullOrBlank()) return ManifestSecuritySignals()
        val doc = runCatching {
            val factory = DocumentBuilderFactory.newInstance().apply {
                isNamespaceAware = false
                runCatching { setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true) }
                runCatching { setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) }
                runCatching { setFeature("http://xml.org/sax/features/external-general-entities", false) }
                runCatching { setFeature("http://xml.org/sax/features/external-parameter-entities", false) }
            }
            factory.newDocumentBuilder().parse(InputSource(StringReader(manifestXml)))
        }.getOrNull() ?: return ManifestSecuritySignals()

        val root = doc.documentElement ?: return ManifestSecuritySignals()
        val appEl = root.childElements("application").firstOrNull() ?: return ManifestSecuritySignals()

        val debuggable = appEl.androidAttr("debuggable")?.toBooleanStrictOrNull()
        val allowBackup = appEl.androidAttr("allowBackup")?.toBooleanStrictOrNull()
        val usesCleartextTraffic = appEl.androidAttr("usesCleartextTraffic")?.toBooleanStrictOrNull()

        var declaresAccessibility = false
        var declaresNotificationListener = false
        var declaresDeviceAdmin = false
        var declaresVpn = false
        var hasLauncher = false
        val unprotectedExported = mutableListOf<String>()

        for (child in appEl.childElements()) {
            val tag = child.tagName
            val permission = child.androidAttr("permission")
            val exported = child.androidAttr("exported")?.toBooleanStrictOrNull() == true
            val filters = child.childElements("intent-filter")
            val actions = filters.flatMap { f -> f.childElements("action").mapNotNull { it.androidAttr("name") } }.toSet()

            when (tag) {
                "service" -> {
                    val isSpecialSystemService =
                        (ACTION_ACCESSIBILITY in actions || permission == PERM_ACCESSIBILITY).also {
                            if (it) declaresAccessibility = true
                        } or
                        (ACTION_NOTIFICATION_LISTENER in actions || permission == PERM_NOTIFICATION_LISTENER).also {
                            if (it) declaresNotificationListener = true
                        } or
                        (ACTION_VPN in actions || permission == PERM_VPN).also {
                            if (it) declaresVpn = true
                        }

                    if (exported && permission == null && !isSpecialSystemService) {
                        unprotectedExported += child.androidAttr("name") ?: tag
                    }
                }

                "receiver" -> {
                    val isDeviceAdmin = ACTION_DEVICE_ADMIN in actions || permission == PERM_DEVICE_ADMIN
                    if (isDeviceAdmin) declaresDeviceAdmin = true
                    if (exported && permission == null && !isDeviceAdmin) {
                        unprotectedExported += child.androidAttr("name") ?: tag
                    }
                }

                "provider" -> {
                    val hasAnyPerm = permission != null ||
                        child.androidAttr("readPermission") != null ||
                        child.androidAttr("writePermission") != null
                    if (exported && !hasAnyPerm) {
                        unprotectedExported += child.androidAttr("name") ?: tag
                    }
                }

                "activity", "activity-alias" -> {
                    val matchesLauncher = filters.any { filter ->
                        val fActions = filter.childElements("action").mapNotNull { it.androidAttr("name") }
                        val fCategories = filter.childElements("category").mapNotNull { it.androidAttr("name") }
                        ACTION_MAIN in fActions &&
                            (CATEGORY_LAUNCHER in fCategories || CATEGORY_LEANBACK_LAUNCHER in fCategories)
                    }
                    if (matchesLauncher) hasLauncher = true
                }
            }
        }

        return ManifestSecuritySignals(
            debuggable = debuggable,
            allowBackup = allowBackup,
            usesCleartextTraffic = usesCleartextTraffic,
            declaresAccessibilityService = declaresAccessibility,
            declaresNotificationListenerService = declaresNotificationListener,
            declaresDeviceAdminReceiver = declaresDeviceAdmin,
            declaresVpnService = declaresVpn,
            hasLauncherActivity = hasLauncher,
            unprotectedExportedComponents = unprotectedExported.distinct().take(10),
        )
    }

    private fun Element.androidAttr(name: String): String? {
        val prefixed = getAttribute("android:$name").takeIf { it.isNotBlank() }
        if (prefixed != null) return prefixed
        return getAttribute(name).takeIf { it.isNotBlank() }
    }

    private fun Element.childElements(tagFilter: String? = null): List<Element> {
        val list = mutableListOf<Element>()
        val children = childNodes
        for (i in 0 until children.length) {
            val node = children.item(i)
            if (node.nodeType == Node.ELEMENT_NODE && node is Element) {
                if (tagFilter == null || node.tagName == tagFilter) list += node
            }
        }
        return list
    }
}
