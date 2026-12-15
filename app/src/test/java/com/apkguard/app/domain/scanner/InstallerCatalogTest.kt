package com.apkguard.app.domain.scanner

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InstallerCatalogTest {

    @Test
    fun `recognizes major known app stores`() {
        val stores = mapOf(
            "com.android.vending" to "Play Store",
            "com.sec.android.app.samsungapps" to "Samsung Galaxy Store",
            "org.fdroid.fdroid" to "F-Droid",
            "com.huawei.appmarket" to "Huawei AppGallery",
            "com.xiaomi.mipicks" to "Xiaomi GetApps",
            "com.amazon.venezia" to "Amazon Appstore",
            "com.heytap.market" to "OPPO App Market",
            "com.vivo.appstore" to "Vivo App Store",
        )
        stores.forEach { (pkg, expectedName) ->
            val info = InstallerCatalog.lookup(pkg)
            assertTrue("$pkg should be known store", info.isKnownStore)
            assertFalse("$pkg should not be sideloaded", info.isSideloaded)
            assertEquals(expectedName, info.name.en)
        }
    }

    @Test
    fun `treats null and system package installers as sideloaded`() {
        listOf(
            null,
            "com.google.android.packageinstaller",
            "com.android.packageinstaller",
            "com.miui.packageinstaller",
            "com.samsung.android.packageinstaller",
        ).forEach { pkg ->
            val info = InstallerCatalog.lookup(pkg)
            assertFalse(info.isKnownStore)
            assertTrue("$pkg should be sideloaded", info.isSideloaded)
            assertTrue(InstallerCatalog.isSideloaded(pkg))
        }
    }

    @Test
    fun `unknown third-party installer includes package id and is not marked known`() {
        val info = InstallerCatalog.lookup("com.custom.enterprise.mdm")
        assertFalse(info.isKnownStore)
        assertFalse(info.isSideloaded)
        assertTrue(info.name.en.contains("com.custom.enterprise.mdm"))
    }
}
