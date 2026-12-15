package com.apkguard.app.domain.scanner

import com.apkguard.app.domain.model.LocalizedText

/**
 * Maps Android installer package names to human-readable store labels and
 * identifies sideloaded installations. Pure Kotlin — unit-testable.
 */
object InstallerCatalog {

    data class StoreInfo(
        val name: LocalizedText,
        val isKnownStore: Boolean,
        val isSideloaded: Boolean,
    )

    private val knownStores: Map<String, LocalizedText> = mapOf(
        "com.android.vending" to LocalizedText("Play Store", "Play Store"),
        "com.sec.android.app.samsungapps" to LocalizedText("Samsung Galaxy Store", "Samsung Galaxy Store"),
        "org.fdroid.fdroid" to LocalizedText("F-Droid", "F-Droid"),
        "org.fdroid.basic" to LocalizedText("F-Droid Basic", "F-Droid Basic"),
        "com.looker.droidify" to LocalizedText("Droid-ify (F-Droid)", "Droid-ify (F-Droid)"),
        "com.huawei.appmarket" to LocalizedText("Huawei AppGallery", "Huawei AppGallery"),
        "com.xiaomi.mipicks" to LocalizedText("Xiaomi GetApps", "Xiaomi GetApps"),
        "com.xiaomi.market" to LocalizedText("Xiaomi GetApps", "Xiaomi GetApps"),
        "com.amazon.venezia" to LocalizedText("Amazon Appstore", "Amazon Appstore"),
        "com.heytap.market" to LocalizedText("OPPO App Market", "OPPO App Market"),
        "com.oppo.market" to LocalizedText("OPPO App Market", "OPPO App Market"),
        "com.vivo.appstore" to LocalizedText("Vivo App Store", "Vivo App Store"),
    )

    private val sideloadInstallers: Set<String> = setOf(
        "com.google.android.packageinstaller",
        "com.android.packageinstaller",
        "com.miui.packageinstaller",
        "com.samsung.android.packageinstaller",
    )

    private val sideloadLabel = LocalizedText(
        th = "ติดตั้งเอง (นอก Store)",
        en = "Sideloaded (outside stores)",
    )

    fun isSideloaded(installerPackage: String?): Boolean =
        installerPackage == null || installerPackage in sideloadInstallers

    fun lookup(installerPackage: String?): StoreInfo {
        if (installerPackage == null || installerPackage in sideloadInstallers) {
            return StoreInfo(
                name = sideloadLabel,
                isKnownStore = false,
                isSideloaded = true,
            )
        }
        val known = knownStores[installerPackage]
        if (known != null) {
            return StoreInfo(
                name = known,
                isKnownStore = true,
                isSideloaded = false,
            )
        }
        return StoreInfo(
            name = LocalizedText("แหล่งอื่น ($installerPackage)", "Other ($installerPackage)"),
            isKnownStore = false,
            isSideloaded = false,
        )
    }
}
