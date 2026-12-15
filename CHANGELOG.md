# สรุปการดำเนินการพัฒนา APK Guard (Phases 1–5)

วันที่บันทึก: 2026-12-14

เอกสารนี้สรุปรายการแก้ไข เพิ่มฟีเจอร์ ปรับโครงสร้าง และผลการตรวจสอบทั้งหมดของโปรเจกต์ **APK Guard** ตั้งแต่ Phase 1 จนถึง Phase 5

---

## Phase 1: แก้บั๊กสำคัญและความถูกต้องของการตรวจ

1. **ปรับเวอร์ชัน Kotlin Plugin ให้ตรงกัน**
   - อัปเดต `org.jetbrains.kotlin.plugin.serialization` ใน `build.gradle.kts` จาก `2.0.20` เป็น `2.2.10` ให้ตรงกับ `kotlin.android` และ `kotlin.plugin.compose`

2. **แก้ตัวอ่าน APK Signing Block v2/v3 และรองรับ v3.1**
   - แก้ตำแหน่งเริ่มอ่าน ID-value pair ใน `ApkSigningBlockReader.kt` จาก `cdOffset - 24L - blockSize + 8L` เป็น `cdOffset - blockSize` พร้อมตรวจ `leadingSize == blockSize`
   - แก้การอ่าน Pair ID เป็น Little-Endian (`readU32Le`) และใช้ `cdOffset` เป็น `Long`
   - เพิ่มการรองรับ v3.1 (`0x1b93ad61L`), ตรวจ `commentLen` และ Central Directory signature (`50 4B 01 02`) เพื่อป้องกัน EOCD ปลอมใน ZIP comment
   - ดึง X.509 certificates จาก signing block ของ v2/v3/v3.1 และรวมกับใบรับรอง v1 แบบไม่ซ้ำกันใน `ApkFileParser.kt`
   - แยกตรวจ `hasV1` จากไฟล์ APK จริงใน `InstalledAppProvider.kt` และเพิ่ม `schemesKnown` ใน `ScanModels.kt` เพื่อไม่ให้เกิดผลลวง `sig:v1only` หรือ `sig:missing` เมื่ออ่านไฟล์ APK ของแอปในเครื่องไม่ได้

3. **แก้บั๊ก Parser, StringsAnalyzer และคำผิดภาษาไทย**
   - แก้ `scanStrings()` ใน `ApkFileParser.kt` ให้รองรับ ZIP entry ที่ `entry.size == -1L` และหัก budget ตามจำนวนไบต์ที่อ่านได้จริงจาก `copyBounded()`
   - เพิ่ม `isValidIpv4()` ใน `StringsAnalyzer.kt` เพื่อกรองตัวเลขเกินช่วง `0..255` และเชื่อม `content://sms` (`hasSmsContentUri`) ออกเป็น Finding `strings:sms_uri` (`MEDIUM`) ใน `ApkStaticAnalyzer.kt`
   - แก้คำผิดภาษาไทยใน `PermissionRiskCatalog.kt` (`"ถือแอปอื่น"` → `"ถอนแอปอื่น"`) และ `ApkStaticAnalyzer.kt` (`"งานสะสม"` → `"งานทดสอบ"`)

4. **แก้ Edge-to-Edge UI, การเรียง Finding และการยกเลิกสแกน**
   - ครอบทั้ง 5 หน้าจอ (`HomeScreen.kt`, `InstalledAppsScreen.kt`, `ScanningScreen.kt`, `ResultScreen.kt`, `SettingsScreen.kt`) ด้วย `Scaffold(contentWindowInsets = WindowInsets.safeDrawing)`
   - เรียงรายการ Findings ตามความรุนแรงด้วย `ScoringEngine.topFindings()` ใน `ResultScreen.kt` และ `ReportShareManager.kt`
   - เพิ่มการจัดการ `scanJob`, `cancelScan()` และ `BackHandler` ใน `ScanViewModel.kt` และ `ScanningScreen.kt`

---

## Phase 2: ยกระดับเครื่องมือวิเคราะห์ความปลอดภัย

5. **วิเคราะห์ `AndroidManifest.xml` เต็มรูปแบบก่อนติดตั้ง**
   - สร้าง `ManifestXmlAnalyzer.kt` (Pure Kotlin + XXE-hardened XML parser) เพื่อตรวจ `debuggable`, `allowBackup`, `usesCleartextTraffic`, `AccessibilityService`, `NotificationListenerService`, `DeviceAdminReceiver`, `VpnService`, แอปซ่อนไอคอน (`manifest:hidden_icon`) และ `exported="true"` components ที่ไม่มี permission ป้องกัน (`manifest:exported_components`)
   - เชื่อมผลจาก `apk.manifestXml` ใน `ApkFileParser.kt`

6. **เพิ่มกฎตรวจจับภัยคุกคามยุคใหม่ / แอปดูดเงิน / โครงสร้างแพ็กเกจ**
   - เพิ่มสิทธิ์ยุคใหม่ 10 รายการใน `PermissionRiskCatalog.kt` (เช่น `BIND_VPN_SERVICE`, `BIND_NOTIFICATION_LISTENER_SERVICE`, `READ_MEDIA_IMAGES/VIDEO/AUDIO`, `USE_FULL_SCREEN_INTENT`, `READ/WRITE_CALENDAR`, `BLUETOOTH_SCAN`, `SCHEDULE_EXACT_ALARM`)
   - เพิ่ม **Banking Trojan / RAT Combo** (`combo:banking_rat`, `CRITICAL`) ใน `ApkStaticAnalyzer.kt`
   - เพิ่ม `inspectStructure()` ใน `ApkFileParser.kt` ตรวจไฟล์ `.apk`/`.dex`/`.jar`/`.odex` ซ้อนใน `assets/` หรือ `res/raw/` (`structure:embedded_payload`), สัญญาณ packer (`structure:packer`) และ Native `.so` (`structure:native_libs`)
   - ปรับปรุง `StringsAnalyzer.kt` กรอง URL โครงสร้างพื้นฐาน (`schemas.android.com`, `www.w3.org` ฯลฯ) และตรวจ `InMemoryDexClassLoader`, `Runtime.getRuntime().exec`, `http://` ไม่เข้ารหัส และ `api.telegram.org/bot` / `discord.com/api/webhooks`

7. **ตรวจใบรับรองไม่ตรงกันกับแอปที่ติดตั้งอยู่ (Repackaged / แอปปลอม)**
   - เพิ่ม `installedComparison()` ใน `InstalledAppProvider.kt` และเปรียบเทียบ SHA-256 ของใบรับรองกับเวอร์ชันที่ติดตั้งอยู่ หากไม่ตรงกันแจ้ง `sig:cert_mismatch_installed` (`CRITICAL`) และแจ้ง `meta:version_downgrade` หากเวอร์ชันต่ำกว่า

8. **รองรับ Split APK (`.xapk`, `.apks`, `.apkm`)**
   - สร้าง `SplitApkExtractor.kt` สำหรับแตก `base.apk` ออกมาวิเคราะห์ใน `ScanController` / `ScanViewModel`

---

## Phase 3: เพิ่มความสะดวกในการใช้งานจริง (UX & Workflow)

9. **รองรับ "เปิดด้วย / แชร์มาที่ APK Guard"**
   - เพิ่ม `ACTION_VIEW` และ `ACTION_SEND` + `launchMode="singleTop"` ใน `AndroidManifest.xml`, รับ URI ใน `MainActivity.kt`, และส่งเข้าคิวสแกนใน `ApkGuardApp.kt`
   - แยกไฟล์สแกนไปเก็บใน `cache/scans/` (`file_paths.xml`) เพื่อให้ `FileProvider` ใช้ส่งติดตั้งต่อได้อย่างปลอดภัย

10. **อัปเกรดหน้าผลลัพธ์ (`ResultScreen.kt`)**
    - กดขยาย/ย่อดู Findings ทั้งหมดได้ (ไม่ตัดที่ 8 รายการ)
    - เพิ่มปุ่มคัดลอก **SHA-256**, ปุ่มเปิดหน้าเว็บ VirusTotal, แสดงขนาดไฟล์ (`fileSizeBytes`), จำนวน DEX และหมวดโครงสร้างไฟล์แพ็กเกจ (`StructureSection`)
    - เพิ่มปุ่มดำเนินการต่อ: **ดำเนินการติดตั้ง APK** (`installLastScannedApk`, ใช้สิทธิ์ `REQUEST_INSTALL_PACKAGES` เฉพาะตอนผู้ใช้กด) และ **เปิดหน้าข้อมูลแอป / ถอนการติดตั้ง** (`openInstalledAppSettings`)

11. **อัปเกรดหน้าแอปที่ติดตั้งแล้ว (`InstalledAppsScreen.kt`)**
    - สร้าง `InstallerCatalog.kt` รู้จัก Store หลัก (Play Store, Samsung Galaxy Store, F-Droid/Droid-ify, Huawei AppGallery, Xiaomi GetApps, Amazon Appstore, OPPO App Market, Vivo App Store) และตัวติดตั้งระบบที่เป็น Sideload
    - เพิ่มชิปกรอง **เฉพาะติดตั้งเอง**, ตัวเรียงลำดับ **ชื่อ / ติดตั้งล่าสุด** และโหมด **สแกนด่วนแอปติดตั้งเอง (Batch Quick Audit)**

---

## Phase 4: ความปลอดภัยของข้อมูล, VirusTotal และการแชร์รายงาน

12. **เข้ารหัส VirusTotal API Key และล้าง Cache อัตโนมัติ**
    - สร้าง `KeystoreCipher.kt` เข้ารหัส API key ด้วย AES-256-GCM ผ่าน `AndroidKeyStore` ใน `SettingsRepository.kt`
    - ล้างไฟล์ชั่วคราว (`scans/`, `shared/`, `scan_cache.apk`, `scan_bundle_cache.zip`) อัตโนมัติใน `ApkGuardApplication.onCreate()`, `reset()` และ `onCleared()`

13. **อัปเกรด `VirusTotalRepository.kt`, หน้า Settings และ Result**
    - ใช้ `Mutex` คุม `throttled()` ให้ thread-safe จริงตามโควตา 4 คำขอ/นาที พร้อมจัดการ `CancellationException`
    - รองรับอัปโหลดไฟล์ใหญ่เกิน 32 MB (สูงสุด **650 MB**) ผ่าน `/api/v3/files/upload_url` และเพิ่ม `verifyApiKey()`
    - เพิ่มปุ่ม **ทดสอบ key** ใน `SettingsScreen.kt` และปุ่ม **ยกเลิก** ระหว่างรอผล VirusTotal ใน `ResultScreen.kt`

14. **ปรับปรุงการส่งออกและแชร์รายงาน**
    - สร้าง `ReportFormatter.kt` รองรับ **Plain Text**, **Markdown (`.md`)** และ **JSON (`.json`)**
    - อัปเดต `ReportShareManager.kt` ให้รองรับ `shareMarkdown()`, `shareJson()` และแก้ `renderCard()` ให้จำกัดบรรทัดและตรวจขอบเขต `footerTopY` เพื่อไม่ให้ข้อความล้นทับ Footer

---

## Phase 5: สถาปัตยกรรม, ชุดทดสอบ และ CI

15. **แยก Gateways & `ScanController` และเพิ่ม Unit Tests**
    - สร้าง `ScanGateways.kt` และ `ScanController.kt` (Pure Kotlin) แยก logic ออกจาก Android `ScanViewModel.kt`
    - เพิ่มชุดทดสอบใหม่: `VtSeverityMapperTest.kt`, `ApkFileParserTest.kt`, `ScanControllerTest.kt` (รวมกับที่เพิ่มใน Phase 1–4 ได้แก่ `ApkSigningBlockReaderTest.kt`, `ManifestXmlAnalyzerTest.kt`, `SplitApkExtractorTest.kt`, `ApkFileParserStructureTest.kt`, `InstallerCatalogTest.kt`, `ReportFormatterTest.kt`)

16. **ตั้งค่า CI & อัปเดตเอกสาร**
    - สร้าง `.github/workflows/ci.yml` รัน `testDebugUnitTest`, `lintDebug` และ `assembleRelease` บน JDK 21 พร้อมอัปโหลดรายงาน
    - อัปเดต `README.md` ให้ตรงกับความสามารถและโครงสร้างล่าสุด

---

## รายการไฟล์ที่สร้างใหม่และแก้ไข

### ไฟล์ที่สร้างใหม่
- `.github/workflows/ci.yml`
- `app/src/main/java/com/apkguard/app/data/apk/SplitApkExtractor.kt`
- `app/src/main/java/com/apkguard/app/data/settings/KeystoreCipher.kt`
- `app/src/main/java/com/apkguard/app/data/share/ReportFormatter.kt`
- `app/src/main/java/com/apkguard/app/domain/scanner/InstallerCatalog.kt`
- `app/src/main/java/com/apkguard/app/domain/scanner/ManifestXmlAnalyzer.kt`
- `app/src/main/java/com/apkguard/app/ui/ScanController.kt`
- `app/src/main/java/com/apkguard/app/ui/ScanGateways.kt`
- `app/src/test/java/com/apkguard/app/data/apk/ApkFileParserStructureTest.kt`
- `app/src/test/java/com/apkguard/app/data/apk/ApkFileParserTest.kt`
- `app/src/test/java/com/apkguard/app/data/apk/ApkSigningBlockReaderTest.kt`
- `app/src/test/java/com/apkguard/app/data/apk/SplitApkExtractorTest.kt`
- `app/src/test/java/com/apkguard/app/data/share/ReportFormatterTest.kt`
- `app/src/test/java/com/apkguard/app/domain/scanner/InstallerCatalogTest.kt`
- `app/src/test/java/com/apkguard/app/domain/scanner/ManifestXmlAnalyzerTest.kt`
- `app/src/test/java/com/apkguard/app/domain/scanner/VtSeverityMapperTest.kt`
- `app/src/test/java/com/apkguard/app/ui/ScanControllerTest.kt`

### ไฟล์ที่แก้ไข
- `build.gradle.kts`, `README.md`
- `app/src/main/AndroidManifest.xml`, `app/src/main/res/xml/file_paths.xml`, `app/src/main/res/values/strings.xml`, `app/src/main/res/values-th/strings.xml`
- `app/src/main/java/com/apkguard/app/ApkGuardApplication.kt`, `MainActivity.kt`
- `app/src/main/java/com/apkguard/app/data/apk/ApkFileParser.kt`, `ApkSigningBlockReader.kt`
- `app/src/main/java/com/apkguard/app/data/installed/InstalledAppProvider.kt`
- `app/src/main/java/com/apkguard/app/data/settings/SettingsRepository.kt`
- `app/src/main/java/com/apkguard/app/data/share/ReportShareManager.kt`
- `app/src/main/java/com/apkguard/app/data/vt/VirusTotalModels.kt`, `VirusTotalRepository.kt`
- `app/src/main/java/com/apkguard/app/domain/model/ScanModels.kt`
- `app/src/main/java/com/apkguard/app/domain/scanner/ApkStaticAnalyzer.kt`, `PermissionRiskCatalog.kt`, `StringsAnalyzer.kt`
- `app/src/main/java/com/apkguard/app/ui/ApkGuardApp.kt`, `ScanViewModel.kt`
- `app/src/main/java/com/apkguard/app/ui/screens/HomeScreen.kt`, `InstalledAppsScreen.kt`, `ResultScreen.kt`, `ScanningScreen.kt`, `SettingsScreen.kt`
- `app/src/test/java/com/apkguard/app/data/vt/VirusTotalModelsTest.kt`
- `app/src/test/java/com/apkguard/app/domain/scanner/ApkStaticAnalyzerTest.kt`, `StringsAnalyzerTest.kt`

---

## ผลการตรวจสอบล่าสุด

- **Unit Tests (`.\run_tests.bat`)**: **82/82 tests ผ่านทั้งหมด** จาก 14 test suites (`0 failures, 0 errors, 0 skipped`)
  - `ApkFileParserStructureTest` (1), `ApkFileParserTest` (5), `ApkSigningBlockReaderTest` (7), `SplitApkExtractorTest` (3), `ReportFormatterTest` (3), `VirusTotalModelsTest` (5), `ApkStaticAnalyzerTest` (19), `InstallerCatalogTest` (3), `ManifestXmlAnalyzerTest` (3), `PermissionRiskCatalogTest` (7), `ScoringEngineTest` (7), `StringsAnalyzerTest` (9), `VtSeverityMapperTest` (2), `ScanControllerTest` (8)
- **Android Lint & Release Build (`.\gradlew.bat lintDebug assembleRelease --console=plain`)**: **BUILD SUCCESSFUL**
- **Debug APK ล่าสุด (`.\gradlew.bat assembleDebug --console=plain`)**: **BUILD SUCCESSFUL**
  - `app/build/outputs/apk/debug/app-debug.apk` (19.05 MB)
  - `app/build/outputs/apk/release/app-release-unsigned.apk` (2.13 MB, unsigned)
