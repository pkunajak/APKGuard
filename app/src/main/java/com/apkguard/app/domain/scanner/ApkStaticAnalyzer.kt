package com.apkguard.app.domain.scanner

import com.apkguard.app.domain.model.ApkStructureInfo
import com.apkguard.app.domain.model.AppFlags
import com.apkguard.app.domain.model.AppIdentity
import com.apkguard.app.domain.model.Finding
import com.apkguard.app.domain.model.FindingCategory
import com.apkguard.app.domain.model.InstalledComparison
import com.apkguard.app.domain.model.LocalizedText
import com.apkguard.app.domain.model.PermissionInfo
import com.apkguard.app.domain.model.RiskLevel
import com.apkguard.app.domain.model.SignatureInfo
import com.apkguard.app.domain.model.Severity
import com.apkguard.app.domain.model.StringsScanResult

/**
 * The on-device static analysis brain: turns parsed APK/app data into findings.
 * Pure Kotlin — no Android dependencies — so every rule is unit-testable.
 */
object ApkStaticAnalyzer {

    data class Input(
        val identity: AppIdentity,
        val permissions: List<PermissionInfo>,
        val signature: SignatureInfo? = null,
        val strings: StringsScanResult? = null,
        val dexCount: Int? = null,
        val appFlags: AppFlags? = null,
        val declaresAccessibilityService: Boolean = false,
        val declaresNotificationListenerService: Boolean = false,
        val declaresDeviceAdminReceiver: Boolean = false,
        val declaresVpnService: Boolean = false,
        val hasLauncherActivity: Boolean? = null,
        val unprotectedExportedComponents: List<String> = emptyList(),
        val structure: ApkStructureInfo? = null,
        val installedComparison: InstalledComparison? = null,
        val isSystemApp: Boolean = false,
        val splitArchiveEntries: Int? = null,
        val nowMs: Long = System.currentTimeMillis(),
    )

    fun analyze(input: Input): List<Finding> = buildList {
        addAll(permissionFindings(input))
        addAll(comboFindings(input))
        addAll(signatureFindings(input))
        addAll(installedComparisonFindings(input))
        addAll(targetSdkFindings(input))
        addAll(appFlagFindings(input))
        addAll(serviceFindings(input))
        addAll(stringsFindings(input))
        addAll(structureFindings(input))
        addAll(metadataFindings(input))
        addAll(dexFindings(input))
    }

    private fun permissionFindings(input: Input): List<Finding> {
        val notable = input.permissions.filter { it.severity == Severity.MEDIUM || it.severity == Severity.HIGH || it.severity == Severity.CRITICAL }
        val individual = notable.map { p ->
            Finding(
                id = "perm:${p.name}",
                category = FindingCategory.PERMISSION,
                severity = p.severity,
                title = LocalizedText(
                    th = "ขอสิทธิ์: ${p.name.substringAfterLast('.')} (${riskLabelTh(p.risk)})",
                    en = "Requests permission: ${p.name.substringAfterLast('.')} (${riskLabelEn(p.risk)})",
                ),
                detail = p.description,
            )
        }
        val lows = input.permissions.filter { it.severity == Severity.LOW }
        val lowAggregated = if (lows.isEmpty()) null else Finding(
            id = "perm:low_aggregate",
            category = FindingCategory.PERMISSION,
            severity = Severity.LOW,
            title = LocalizedText(
                "ขอสิทธิ์ที่ควรระวังอีก ${lows.size} รายการ",
                "Requests ${lows.size} more permissions worth noting",
            ),
            detail = LocalizedText(
                th = lows.joinToString("\n") { "• ${it.name.substringAfterLast('.')}" },
                en = lows.joinToString("\n") { "• ${it.name.substringAfterLast('.')}" },
            ),
        )
        return individual + listOfNotNull(lowAggregated)
    }

    private fun comboFindings(input: Input): List<Finding> {
        val perms = input.permissions.map { it.name }.toSet()
        val hasSms = perms.any { it.endsWith("SMS") && it != "android.permission.SEND_SMS" } || perms.contains("android.permission.SEND_SMS")
        val hasContacts = perms.contains("android.permission.READ_CONTACTS") || perms.contains("android.permission.WRITE_CONTACTS")
        val hasCallLog = perms.contains("android.permission.READ_CALL_LOG")
        val hasLocation = perms.contains("android.permission.ACCESS_FINE_LOCATION") || perms.contains("android.permission.ACCESS_COARSE_LOCATION")

        val spywareCombo = hasSms && (hasContacts || hasCallLog) && hasLocation
        val dropperCombo = perms.contains("android.permission.REQUEST_INSTALL_PACKAGES") &&
            (perms.contains("android.permission.SYSTEM_ALERT_WINDOW") || input.declaresAccessibilityService)
        val hasAccessibility = input.declaresAccessibilityService ||
            perms.contains("android.permission.BIND_ACCESSIBILITY_SERVICE")
        val hasBankingSupport = perms.contains("android.permission.SYSTEM_ALERT_WINDOW") ||
            input.declaresNotificationListenerService ||
            perms.contains("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE") ||
            perms.contains("android.permission.RECEIVE_BOOT_COMPLETED") ||
            perms.contains("android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS")
        val bankingRatCombo = hasAccessibility && hasBankingSupport

        return buildList {
            if (spywareCombo) add(
                Finding(
                    id = "combo:spyware",
                    category = FindingCategory.PERMISSION,
                    severity = Severity.CRITICAL,
                    title = LocalizedText(
                        "ชุดสิทธิ์แบบแอปสอดแนม (spyware)",
                        "Permission combo typical of spyware",
                    ),
                    detail = LocalizedText(
                        "แอปนี้ขอข้อความ + รายชื่อ/ประวัติโทร + ตำแหน่งพร้อมกัน — รูปแบบเดียวกับมัลแวร์ขโมยข้อมูลส่วนตัว",
                        "Requests messaging + contacts/call log + location together — the classic stalkerware/malware pattern",
                    ),
                ),
            )
            if (dropperCombo) add(
                Finding(
                    id = "combo:dropper",
                    category = FindingCategory.PERMISSION,
                    severity = Severity.HIGH,
                    title = LocalizedText(
                        "สามารถโหลดแอปเพิ่มและหลอกผู้ใช้ได้",
                        "Can install more apps and deceive the user",
                    ),
                    detail = LocalizedText(
                        "การขอสิทธิ์ติดตั้งแอปเพิ่ม ร่วมกับการวาดทับหน้าจอหรือ Accessibility ทำให้สามารถลอบติดตั้งแอปอันตรายโดยคุณไม่ทันสังเกต",
                        "Requesting install rights combined with overlay or accessibility access allows silent installation of further malicious apps",
                    ),
                ),
            )
            if (bankingRatCombo) add(
                Finding(
                    id = "combo:banking_rat",
                    category = FindingCategory.PERMISSION,
                    severity = Severity.CRITICAL,
                    title = LocalizedText(
                        "ชุดสิทธิ์คล้ายแอปดูดเงิน / ควบคุมเครื่องระยะไกล",
                        "Permission combo typical of banking trojan / RAT",
                    ),
                    detail = LocalizedText(
                        "ใช้ Accessibility อ่านและกดหน้าจอร่วมกับสิทธิ์ซ้อนหน้าจอ/อ่านแจ้งเตือน/ทำงานเบื้องหลังตลอดเวลา — รูปแบบหลักของแอปดูดเงินในไทย",
                        "Combines Accessibility screen control with overlay, notification reading, or persistent background execution — hallmark of mobile banking trojans",
                    ),
                ),
            )
        }
    }

    private fun signatureFindings(input: Input): List<Finding> {
        val sig = input.signature ?: return emptyList()
        val out = mutableListOf<Finding>()
        val noCerts = sig.certificates.isEmpty()

        if (noCerts && !sig.hasV2 && !sig.hasV3 && sig.schemesKnown) {
            out += Finding(
                id = "sig:missing",
                category = FindingCategory.SIGNATURE,
                severity = Severity.CRITICAL,
                title = LocalizedText("ไม่พบลายเซ็นดิจิทัล", "No digital signature found"),
                detail = LocalizedText(
                    "APK ปกติต้องมีลายเซ็นเสมอ ไม่พบลายเซ็นแสดงว่าไฟล์ถูกแก้ไขหรือสร้างอย่างไม่ถูกต้อง — ไม่ควรติดตั้ง",
                    "Every valid APK is signed; a missing signature means the file was tampered with or built incorrectly — do not install",
                ),
            )
            return out
        }
        if (sig.certificates.any { it.isDebug }) {
            out += Finding(
                id = "sig:debug",
                category = FindingCategory.SIGNATURE,
                severity = Severity.HIGH,
                title = LocalizedText("เซ็นด้วยใบรับรองชั่วคราว (debug)", "Signed with a debug certificate"),
                detail = LocalizedText(
                    "ใบรับรอง debug ใช้สำหรับทดสอบเท่านั้น แอปที่เผยแพร่จริงไม่ควรใช้ — อาจเป็นงานทดสอบของนักพัฒนาหรือแอปปลอม",
                    "Debug certificates are for development only; released apps should never use one — possibly a leaked build or an impersonation",
                ),
            )
        }
        val expired = sig.certificates.filter { c -> (c.notAfterMs ?: Long.MAX_VALUE) < input.nowMs }
        if (expired.isNotEmpty()) {
            out += Finding(
                id = "sig:expired",
                category = FindingCategory.SIGNATURE,
                severity = Severity.MEDIUM,
                title = LocalizedText("ใบรับรองหมดอายุ", "Signing certificate has expired"),
                detail = LocalizedText(
                    "แอปเก่าที่เซ็นนานมาแล้ว ไม่ได้แปลว่าอันตราย แต่บอกว่าไม่มีการอัปเดตดูแลอีกแล้ว",
                    "Signed long ago and never renewed; not necessarily malicious, but the app is no longer maintained",
                ),
            )
        }
        if (sig.schemesKnown && !sig.hasV2 && !sig.hasV3) {
            out += Finding(
                id = "sig:v1only",
                category = FindingCategory.SIGNATURE,
                severity = Severity.MEDIUM,
                title = LocalizedText("เซ็นแบบเก่า (v1) เท่านั้น", "Signed with the legacy v1 scheme only"),
                detail = LocalizedText(
                    "รูปแบบ v1 เป็นมาตรฐานเก่ากว่าปี 2016 และอ่อนแอกว่า v2/v3 ที่ Android รุ่นใหม่ใช้",
                    "The v1 scheme predates 2016 and is weaker than the v2/v3 schemes used by modern Android",
                ),
            )
        }
        return out
    }

    private fun targetSdkFindings(input: Input): List<Finding> {
        val target = input.identity.targetSdk ?: return emptyList()
        return when {
            target < 23 -> listOf(
                Finding(
                    id = "manifest:target_sdk_ancient",
                    category = FindingCategory.MANIFEST,
                    severity = Severity.MEDIUM,
                    title = LocalizedText("สร้างสำหรับ Android รุ่นเก่ามาก", "Targets a very old Android version"),
                    detail = LocalizedText(
                        "กำหนด targetSdk ต่ำกว่า 23 ทำให้หลบเลี่ยงข้อจำกัดความปลอดภัยสมัยใหม่ เช่น การขอสิทธิ์ทีละอย่างตอนใช้งาน",
                        "targetSdk below 23 opts out of modern runtime permission restrictions",
                    ),
                ),
            )
            target < 26 -> listOf(
                Finding(
                    id = "manifest:target_sdk_old",
                    category = FindingCategory.MANIFEST,
                    severity = Severity.LOW,
                    title = LocalizedText("กำหนด target SDK ค่อนข้างเก่า", "Targets a fairly old SDK"),
                    detail = LocalizedText(
                        "แอปที่ไม่อัปเดตตาม Android รุ่นใหม่ อาจมีช่องโหว่ที่ถูกแก้ไปแล้วในเวอร์ชันใหม่",
                        "Apps not updated for newer Android may carry already-fixed vulnerabilities",
                    ),
                ),
            )
            else -> emptyList()
        }
    }

    private fun appFlagFindings(input: Input): List<Finding> {
        val flags = input.appFlags ?: return emptyList()
        val out = mutableListOf<Finding>()
        if (flags.debuggable == true) {
            out += Finding(
                id = "manifest:debuggable",
                category = FindingCategory.MANIFEST,
                severity = Severity.HIGH,
                title = LocalizedText("เปิดโหมด debug ไว้", "Ships with debug mode enabled"),
                detail = LocalizedText(
                    "โหมด debug เปิดให้เข้าถึงข้อมูลภายในแอปได้ง่าย ไม่ควรปรากฏในแอปที่เผยแพร่จริง",
                    "Debug mode exposes the app internals and must never ship in production builds",
                ),
            )
        }
        if (flags.allowBackup == true) {
            out += Finding(
                id = "manifest:allow_backup",
                category = FindingCategory.MANIFEST,
                severity = Severity.LOW,
                title = LocalizedText("อนุญาตให้สำรองข้อมูลแอป", "Allows app data backup"),
                detail = LocalizedText(
                    "ข้อมูลในแอปสามารถดึงออกมาผ่าน adb backup ได้ — ควรปิดสำหรับแอปที่เก็บข้อมูลอ่อนไหว",
                    "App data can be extracted via adb backup — should be off for sensitive apps",
                ),
            )
        }
        if (flags.usesCleartextTraffic == true) {
            out += Finding(
                id = "manifest:cleartext_traffic",
                category = FindingCategory.MANIFEST,
                severity = Severity.LOW,
                title = LocalizedText("อนุญาตให้ส่งข้อมูลแบบไม่เข้ารหัส (HTTP)", "Allows unencrypted HTTP traffic"),
                detail = LocalizedText(
                    "เปิด usesCleartextTraffic=true ทำให้ข้อมูลที่ส่งผ่านเครือข่ายเสี่ยงถูกดักฟังได้",
                    "Sets usesCleartextTraffic=true, exposing network traffic to interception",
                ),
            )
        }
        return out
    }

    private fun serviceFindings(input: Input): List<Finding> {
        val out = mutableListOf<Finding>()
        if (input.declaresAccessibilityService) {
            out += Finding(
                id = "service:accessibility",
                category = FindingCategory.MANIFEST,
                severity = Severity.HIGH,
                title = LocalizedText("มีบริการ Accessibility (อ่านหน้าจอ)", "Declares an accessibility service (screen reader)"),
                detail = LocalizedText(
                    "บริการนี้อ่านได้ทุกอย่างที่แสดงบนหน้าจอและควบคุมการแตะได้ — ถ้าไม่ใช่แอปช่วยพิเศษจริง ๆ นี่คือสัญญาณอันตรายชัดเจน",
                    "Accessibility services read everything on screen and can inject touches — anything other than a genuine assistive app is a major red flag",
                ),
            )
        }
        if (input.declaresNotificationListenerService) {
            out += Finding(
                id = "service:notification_listener",
                category = FindingCategory.MANIFEST,
                severity = Severity.MEDIUM,
                title = LocalizedText("อ่านการแจ้งเตือนทั้งหมด", "Reads all notifications"),
                detail = LocalizedText(
                    "สามารถอ่าน OTP และข้อความสำคัญจากการแจ้งเตือนของทุกแอปได้",
                    "Can read OTP codes and messages from every app's notifications",
                ),
            )
        }
        if (input.declaresDeviceAdminReceiver) {
            out += Finding(
                id = "service:device_admin",
                category = FindingCategory.MANIFEST,
                severity = Severity.HIGH,
                title = LocalizedText("มีตัวรับสิทธิ์ผู้ดูแลอุปกรณ์ (Device Admin)", "Declares a Device Admin receiver"),
                detail = LocalizedText(
                    "สามารถขอล็อกหน้าจอ ล้างข้อมูล หรือป้องกันการถอนการติดตั้งได้",
                    "Can lock/wipe the device or block uninstallation if granted admin rights",
                ),
            )
        }
        if (input.declaresVpnService) {
            out += Finding(
                id = "service:vpn",
                category = FindingCategory.MANIFEST,
                severity = Severity.MEDIUM,
                title = LocalizedText("มีบริการ VPN (ดักจับทราฟฟิกเครือข่าย)", "Declares a VPN service"),
                detail = LocalizedText(
                    "หากไม่ใช่แอป VPN หรือบล็อกโฆษณา แอปสามารถใช้สิทธิ์นี้ดักดูข้อมูลอินเทอร์เน็ตทั้งหมดได้",
                    "Unless this is a genuine VPN or firewall app, it can intercept all device traffic",
                ),
            )
        }
        if (input.hasLauncherActivity == false && !input.isSystemApp) {
            val hasSensitiveCap = input.declaresAccessibilityService ||
                input.declaresNotificationListenerService ||
                input.declaresDeviceAdminReceiver ||
                input.permissions.any { it.risk == RiskLevel.DANGEROUS }
            out += Finding(
                id = "manifest:hidden_icon",
                category = FindingCategory.MANIFEST,
                severity = if (hasSensitiveCap) Severity.MEDIUM else Severity.LOW,
                title = LocalizedText("ไม่มีไอคอนบนหน้าจอหลัก (ซ่อนตัว)", "No launcher icon declared (hidden app)"),
                detail = LocalizedText(
                    "แอปไม่ได้ประกาศ activity สำหรับเปิดจากหน้าโฮม — มัลแวร์มักซ่อนไอคอนเพื่อไม่ให้ผู้ใช้สังเกตเห็น",
                    "No LAUNCHER activity found — malware often hides its icon so it is harder to notice and remove",
                ),
            )
        }
        if (input.unprotectedExportedComponents.isNotEmpty()) {
            val sample = input.unprotectedExportedComponents.take(5).joinToString(", ")
            out += Finding(
                id = "manifest:exported_components",
                category = FindingCategory.MANIFEST,
                severity = Severity.LOW,
                title = LocalizedText(
                    "เปิด Component สู่ภายนอกโดยไม่ล็อกสิทธิ์ (${input.unprotectedExportedComponents.size} จุด)",
                    "Unprotected exported components (${input.unprotectedExportedComponents.size})",
                ),
                detail = LocalizedText(
                    "แอปอื่นในเครื่องอาจเรียกใช้งาน component เหล่านี้ได้โดยตรง: $sample",
                    "Other apps on the device may invoke these components directly: $sample",
                ),
            )
        }
        return out
    }

    private fun stringsFindings(input: Input): List<Finding> {
        val s = input.strings ?: return emptyList()
        val out = mutableListOf<Finding>()
        if (s.rootToolHits.isNotEmpty()) {
            out += Finding(
                id = "strings:root_tools",
                category = FindingCategory.STRINGS,
                severity = Severity.MEDIUM,
                title = LocalizedText("พบสตริงเกี่ยวกับเครื่องมือ root", "Contains root-tool strings"),
                detail = LocalizedText(
                    "พบคำที่เกี่ยวข้องกับการรูทเครื่อง (su/Magisk) หรือการเปลี่ยนสิทธิ์ไฟล์ — บางแอปปกติก็มี แต่ควรตรวจสอบเพิ่ม",
                    "References to su/Magisk or permission changes found — some legitimate apps include these, but worth investigating",
                ),
            )
        }
        if (s.hasDexClassLoader) {
            out += Finding(
                id = "strings:dexclassloader",
                category = FindingCategory.STRINGS,
                severity = Severity.MEDIUM,
                title = LocalizedText("โหลดโค้ดเพิ่มขณะทำงาน", "Loads extra code at runtime"),
                detail = LocalizedText(
                    "ใช้ DexClassLoader ดึงโค้ดจากภายนอกมารันตอนที่แอปทำงาน — ทำให้ตรวจสอบล่วงหน้าไม่ได้ว่าโค้ดนั้นทำอะไร",
                    "Uses DexClassLoader to run downloaded code, which cannot be pre-audited",
                ),
            )
        }
        if (s.hasSmsContentUri) {
            out += Finding(
                id = "strings:sms_uri",
                category = FindingCategory.STRINGS,
                severity = Severity.MEDIUM,
                title = LocalizedText("เข้าถึงฐานข้อมูล SMS โดยตรง", "Accesses SMS database URI directly"),
                detail = LocalizedText(
                    "พบการอ้างอิง content://sms ในไฟล์โค้ด — ใช้สำหรับอ่านข้อความ SMS หรือรหัส OTP โดยตรง",
                    "References content://sms in code — used to read SMS messages or OTP codes directly",
                ),
            )
        }
        if (s.c2WebhookHits.isNotEmpty()) {
            out += Finding(
                id = "strings:c2_webhook",
                category = FindingCategory.STRINGS,
                severity = Severity.HIGH,
                title = LocalizedText("พบช่องทางส่งข้อมูลออก (Telegram/Discord Webhook)", "Embedded Telegram/Discord exfiltration endpoint"),
                detail = LocalizedText(
                    "พบ URL สำหรับส่งข้อมูลผ่าน Bot/Webhook (${s.c2WebhookHits.joinToString(", ")}) — มักใช้โดยมัลแวร์ขโมยข้อมูล",
                    "Found Bot/Webhook URL (${s.c2WebhookHits.joinToString(", ")}) — commonly abused by stealers to exfiltrate data",
                ),
            )
        }
        if (s.hasShellExec) {
            out += Finding(
                id = "strings:shell_exec",
                category = FindingCategory.STRINGS,
                severity = Severity.LOW,
                title = LocalizedText("พบการเรียกใช้คำสั่ง Shell", "References shell command execution"),
                detail = LocalizedText(
                    "พบ Runtime.getRuntime().exec ในไฟล์โค้ด — สามารถรันคำสั่งระดับระบบได้",
                    "References Runtime.getRuntime().exec in bytecode",
                ),
            )
        }
        if (s.rawIps.isNotEmpty()) {
            out += Finding(
                id = "strings:raw_ips",
                category = FindingCategory.STRINGS,
                severity = Severity.LOW,
                title = LocalizedText("สื่อสารกับ IP ตรง ๆ", "Talks to raw IP addresses"),
                detail = LocalizedText(
                    "พบที่อยู่ IP ฝังอยู่ในไฟล์ — เซิร์ฟเวอร์ที่ไม่ใช้ชื่อโดเมนมักเป็นสัญญาณของคอมมานด์เซ็นเตอร์",
                    "Embedded IP addresses found; servers without domain names are a common command-and-control pattern",
                ),
            )
        }
        if (s.cleartextUrls.isNotEmpty()) {
            out += Finding(
                id = "strings:cleartext_urls",
                category = FindingCategory.STRINGS,
                severity = Severity.LOW,
                title = LocalizedText("พบลิงก์แบบไม่เข้ารหัส (${s.cleartextUrls.size} http://)", "Contains unencrypted HTTP URLs (${s.cleartextUrls.size})"),
                detail = LocalizedText(
                    th = s.cleartextUrls.take(5).joinToString("\n"),
                    en = s.cleartextUrls.take(5).joinToString("\n"),
                ),
            )
        }
        if (s.urls.isNotEmpty()) {
            out += Finding(
                id = "strings:urls",
                category = FindingCategory.STRINGS,
                severity = Severity.INFO,
                title = LocalizedText("พบ URL ฝังอยู่ ${s.urls.size} รายการ", "Contains ${s.urls.size} embedded URLs"),
                detail = LocalizedText(
                    th = s.urls.take(10).joinToString("\n"),
                    en = s.urls.take(10).joinToString("\n"),
                ),
            )
        }
        return out
    }

    private fun structureFindings(input: Input): List<Finding> {
        val st = input.structure ?: return emptyList()
        val out = mutableListOf<Finding>()
        if (st.embeddedExecutables.isNotEmpty()) {
            val sample = st.embeddedExecutables.take(5).joinToString(", ")
            out += Finding(
                id = "structure:embedded_payload",
                category = FindingCategory.MANIFEST,
                severity = Severity.HIGH,
                title = LocalizedText(
                    "ซ่อนไฟล์โค้ด/APK ไว้ภายใน (${st.embeddedExecutables.size} ไฟล์)",
                    "Hides embedded APK/DEX payloads (${st.embeddedExecutables.size})",
                ),
                detail = LocalizedText(
                    "พบไฟล์ปฏิบัติการซ่อนอยู่ใน assets/raw ($sample) — มักเป็นตัวโหลดมัลแวร์ขั้นที่สอง",
                    "Executable files embedded in assets/raw ($sample) — common second-stage dropper technique",
                ),
            )
        }
        if (st.packerIndicators.isNotEmpty()) {
            val hits = st.packerIndicators.joinToString(", ")
            out += Finding(
                id = "structure:packer",
                category = FindingCategory.MANIFEST,
                severity = Severity.MEDIUM,
                title = LocalizedText("ตรวจพบสัญญาณการแพ็ก/ปกปิดโค้ด", "Packer / obfuscation wrapper detected"),
                detail = LocalizedText(
                    "พบไฟล์ที่เกี่ยวข้องกับตัวแพ็ก ($hits) — อาจทำให้การตรวจโค้ดแบบนิ่งมองเห็นไม่ครบ",
                    "Detected packer artifacts ($hits) — static inspection may not see the unpacked payload",
                ),
            )
        }
        if (st.nativeLibraries.isNotEmpty()) {
            val sample = st.nativeLibraries.take(6).joinToString(", ")
            out += Finding(
                id = "structure:native_libs",
                category = FindingCategory.MANIFEST,
                severity = Severity.INFO,
                title = LocalizedText(
                    "มี Native Library (.so) ${st.nativeLibraries.size} ไฟล์",
                    "Includes ${st.nativeLibraries.size} native (.so) libraries",
                ),
                detail = LocalizedText(sample, sample),
            )
        }
        return out
    }

    private fun installedComparisonFindings(input: Input): List<Finding> {
        if (input.identity.isInstalledApp) return emptyList()
        val cmp = input.installedComparison ?: return emptyList()
        val out = mutableListOf<Finding>()

        val apkCerts = input.signature?.certificates?.mapNotNull { it.sha256 }?.toSet().orEmpty()
        if (apkCerts.isNotEmpty() && cmp.installedCertSha256s.isNotEmpty() && apkCerts.intersect(cmp.installedCertSha256s).isEmpty()) {
            out += Finding(
                id = "sig:cert_mismatch_installed",
                category = FindingCategory.SIGNATURE,
                severity = Severity.CRITICAL,
                title = LocalizedText(
                    "ลายเซ็นไม่ตรงกับแอปที่ติดตั้งอยู่ (เสี่ยงแอปปลอม/ดัดแปลง)",
                    "Certificate does not match installed app (possible repackaged fake)",
                ),
                detail = LocalizedText(
                    "แพ็กเกจ ${input.identity.packageName} มีอยู่ในเครื่องแล้ว แต่ไฟล์นี้เซ็นด้วยคนละกุญแจ — อาจเป็นแอปปลอมหรือถูกแก้ไข",
                    "Package ${input.identity.packageName} is already installed with a different signing key — likely tampered or an impersonation",
                ),
            )
        }
        val apkVer = input.identity.versionCode
        val installedVer = cmp.installedVersionCode
        if (apkVer != null && installedVer != null && apkVer < installedVer) {
            out += Finding(
                id = "meta:version_downgrade",
                category = FindingCategory.METADATA,
                severity = Severity.LOW,
                title = LocalizedText("เวอร์ชันเก่ากว่าแอปที่ติดตั้งอยู่", "Older version than currently installed"),
                detail = LocalizedText(
                    "ไฟล์นี้เป็นเวอร์ชัน $apkVer ขณะที่ในเครื่องมีเวอร์ชัน $installedVer อยู่แล้ว",
                    "This APK is version code $apkVer while version code $installedVer is installed",
                ),
            )
        }
        return out
    }

    private fun metadataFindings(input: Input): List<Finding> {
        val out = mutableListOf<Finding>()
        if (input.splitArchiveEntries != null && input.splitArchiveEntries > 1) {
            out += Finding(
                id = "meta:split_apk_bundle",
                category = FindingCategory.METADATA,
                severity = Severity.INFO,
                title = LocalizedText(
                    "สแกน base.apk จากชุด Split APK (${input.splitArchiveEntries} ไฟล์)",
                    "Scanned base APK from split bundle (${input.splitArchiveEntries} APKs)",
                ),
                detail = LocalizedText(
                    "ไฟล์ชุดติดตั้งมีหลาย APK แยกตามสถาปัตยกรรม/ภาษา ระบบจึงดึง APK หลักมาวิเคราะห์ให้แล้ว",
                    "Split archive contained multiple APKs; extracted and analyzed the base APK",
                ),
            )
        }
        if (input.identity.isInstalledApp && InstallerCatalog.isSideloaded(input.identity.installerPackage)) {
            out += Finding(
                id = "meta:side_loaded",
                category = FindingCategory.METADATA,
                severity = Severity.INFO,
                title = LocalizedText("ติดตั้งนอกร้านค้า", "Installed outside any store"),
                detail = LocalizedText(
                    "แอปนี้ถูกติดตั้งโดยตรงจากไฟล์ APK — ไม่ได้ผ่านการตรวจสอบของร้านค้าใด ๆ ไม่ใช่ความผิดปกติ แต่ควรรู้ไว้",
                    "Sideloaded from an APK file with no store review; not an anomaly by itself, but good to know",
                ),
            )
        }
        return out
    }

    private fun dexFindings(input: Input): List<Finding> {
        val count = input.dexCount ?: return emptyList()
        return if (count > 1) listOf(
            Finding(
                id = "manifest:multiple_dex",
                category = FindingCategory.MANIFEST,
                severity = Severity.INFO,
                title = LocalizedText("มีไฟล์โค้ด (DEX) $count ไฟล์", "Bundles $count DEX code files"),
                detail = LocalizedText(
                    "แอปขนาดใหญ่หรือมีไลบรารีจำนวนมากจะมีหลายไฟล์ DEX — เป็นเรื่องปกติ",
                    "Large apps and apps with many libraries ship multiple DEX files — this is normal",
                ),
            ),
        ) else emptyList()
    }

    private fun riskLabelTh(risk: RiskLevel) = when (risk) {
        RiskLevel.SAFE -> "ทั่วไป"
        RiskLevel.NOTEWORTHY -> "ควรระวัง"
        RiskLevel.DANGEROUS -> "อันตราย"
    }

    private fun riskLabelEn(risk: RiskLevel) = when (risk) {
        RiskLevel.SAFE -> "standard"
        RiskLevel.NOTEWORTHY -> "use with care"
        RiskLevel.DANGEROUS -> "dangerous"
    }
}
