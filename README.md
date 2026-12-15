# APK Guard — ตรวจก่อนติดตั้ง 🔐

แอป Android สำหรับตรวจสอบความปลอดภัยของไฟล์ APK / Split APK และแอปที่ติดตั้งแล้ว ออกแบบมาเพื่อ **ผู้ใช้ทั่วไป** — แสดงผลแบบง่าย (ปลอดภัย / น่าสงสัย / อันตราย) พร้อมคำอธิบายภาษาชาวบ้าน และกดดูรายละเอียดเชิงเทคนิคได้เมื่อต้องการ

An Android app that checks APK / Split APK files and installed apps for security risks, built for everyday users: a clear verdict (SAFE / SUSPICIOUS / DANGEROUS) with plain-language explanations, plus full technical details on demand.

---

## ✨ ฟีเจอร์ / Features

- **สแกนไฟล์ `.apk` และชุด Split APK (`.xapk`, `.apks`, `.apkm`)** จากเครื่องผ่าน file picker หรือส่งตรงจากแอปอื่นด้วย "เปิดด้วย / แชร์มาที่ APK Guard"
  Scan `.apk` and split APK bundles (`.xapk`, `.apks`, `.apkm`) via the system picker or Open-with / Share from other apps.
- **ตรวจแอปที่ติดตั้งแล้ว** พร้อมระบุร้านค้าต้นทาง (Play Store, Galaxy Store, F-Droid, AppGallery, Xiaomi GetApps, Amazon, OPPO/Vivo) หรือ sideload, กรองเฉพาะแอปติดตั้งเอง, เรียงตามติดตั้งล่าสุด และโหมด **สแกนด่วนแอปติดตั้งเองทั้งหมด**
  Audit installed apps with store attribution, sideload filtering, recent-install sorting, and batch quick audit.
- **วิเคราะห์บนเครื่อง (ออฟไลน์ 100%)**:
  - สิทธิ์ที่เสี่ยงและชุดสิทธิ์อันตราย (spyware, dropper, banking trojan / RAT)
  - วิเคราะห์ `AndroidManifest.xml` เต็มรูปแบบก่อนติดตั้ง (`debuggable`, `allowBackup`, `usesCleartextTraffic`, Accessibility / Notification Listener / Device Admin / VPN services, แอปซ่อนไอคอน, exported components ที่ไม่มีสิทธิ์ป้องกัน)
  - ลายเซ็นดิจิทัล v1 / v2 / v3 / v3.1 พร้อมดึงใบรับรอง X.509 (debug certificate, ใบรับรองหมดอายุ) และตรวจใบรับรองไม่ตรงกันกับแอปที่ติดตั้งอยู่ (repackaged/fake app)
  - โครงสร้างแพ็กเกจ (ไฟล์ `.apk`/`.dex`/`.jar` ซ้อนใน `assets/` หรือ `res/raw/`, สัญญาณ packer, Native `.so` libs) และสตริงที่น่าสงสัย (URL, `http://` ไม่เข้ารหัส, IP, root tools, `DexClassLoader`, `content://sms`, Telegram/Discord webhooks)
- **คะแนนความเสี่ยง 0–100** → ปลอดภัย (0–29) / น่าสงสัย (30–69) / อันตราย (70+)
  0–100 risk score → SAFE / SUSPICIOUS / DANGEROUS.
- **VirusTotal (โหมดเสริม ปิดไว้โดยดีฟอลต์)**: ใช้ API key ฟรีของผู้ใช้เอง (เข้ารหัสด้วย Android Keystore) — ค้นหาด้วย hash ก่อนเสมอ อัปโหลดไฟล์จริงเฉพาะเมื่อผู้ใช้กดยืนยัน (รองรับสูงสุด 650 MB ผ่าน `/files/upload_url`), คุมโควตา 4 คำขอ/นาทีแบบ thread-safe, มีปุ่มทดสอบ API key และยกเลิกระหว่างรอ
  Optional VirusTotal (off by default, API key encrypted with Android Keystore): hash lookup first, file upload up to 650 MB only with explicit consent, thread-safe 4-req/min throttling, API key test, and scan cancellation.
- **แชร์ / ส่งออกรายงาน** เป็นข้อความ, การ์ดรูปภาพ PNG, Markdown (`.md`) และ JSON (`.json`)
  Share or export reports as plain text, PNG card, Markdown, or JSON.
- **สองภาษา** ไทย/อังกฤษ สลับได้ในแอป / Thai + English with in-app switch.
- **ไม่เก็บประวัติ ไม่มีโฆษณา ไม่มี tracker** — ผลการตรวจอยู่ในหน่วยความจำเท่านั้น และล้างไฟล์ชั่วคราวใน cache อัตโนมัติ
  No scan history, no ads, no trackers — results live in memory only and temporary caches are cleaned automatically.

## 🛠 สิ่งที่ต้องมี / Requirements

- Android Studio (Koala หรือใหม่กว่า) / AGP 9.5+
- JDK 21 (แนะนำ JBR 21 ที่มากับ Android Studio)
- อุปกรณ์/อีมูเลเตอร์ Android 8.0 (API 26) ขึ้นไป

## 🚀 วิธี build / Building

```bash
# เปิดโฟลเดอร์ ApkGuard ใน Android Studio แล้วกด Run
# หรือ build ด้วยคำสั่ง:
gradlew.bat assembleDebug        # Windows
./gradlew assembleDebug          # macOS/Linux
```

ไฟล์ APK ที่ build เสร็จอยู่ที่ `app/build/outputs/apk/debug/app-debug.apk`

## 🧪 รันทดสอบ & ตรวจสอบ / Tests & Lint

```bash
run_tests.bat                    # Windows (ตั้ง JAVA_HOME เป็น JBR 21 ให้อัตโนมัติ)
./gradlew testDebugUnitTest      # macOS/Linux
./gradlew lintDebug assembleRelease
```

ครอบคลุม: เครื่องยนต์ให้คะแนน, แค็ตตาล็อกความเสี่ยงของสิทธิ์, แค็ตตาล็อกร้านค้า, ตัววิเคราะห์ `AndroidManifest.xml`, ตัวอ่าน Signing Block v2/v3/v3.1, ตัวแตก Split APK, ตัวสแกนโครงสร้างและสตริง, VirusTotal DTOs, ตัวจัดรูปแบบรายงาน (Text/Markdown/JSON), และ `ScanController`

## 🔑 การใช้ VirusTotal

1. สมัครบัญชีฟรีที่ [virustotal.com](https://www.virustotal.com)
2. ไปที่โปรไฟล์ → คัดลอก **API key**
3. ในแอป: การตั้งค่า → วาง key → กด **ทดสอบ key** → **บันทึก** (key จะถูกเข้ารหัสด้วย Android Keystore)
4. หน้าผลการตรวจจะมีปุ่ม “ตรวจกับ VirusTotal” และลิงก์ดูผลบนเว็บ VirusTotal

บัญชีฟรี: 4 คำขอ/นาที, อัปโหลดไฟล์ได้สูงสุด 650 MB — แอปจัดการให้ทั้งหมด

## 📱 สิทธิ์ที่แอปนี้ขอ / App permissions

| สิทธิ์ | เหตุผล |
|---|---|
| `INTERNET` | ใช้เฉพาะเมื่อผู้ใช้กดตรวจหรือทดสอบ API key กับ VirusTotal เท่านั้น |
| `QUERY_ALL_PACKAGES` | ดึงรายการแอปที่ติดตั้งแล้วเพื่อตรวจสอบ |
| `REQUEST_INSTALL_PACKAGES` | ใช้เฉพาะเมื่อผู้ใช้กดปุ่ม “ดำเนินการติดตั้ง APK” หลังสแกนไฟล์ที่ปลอดภัย |

> ⚠️ Google Play จำกัดการใช้ `QUERY_ALL_PACKAGES` และ `REQUEST_INSTALL_PACKAGES` — แอปนี้ออกแบบมาเพื่อแจกจ่ายแบบ sideload / FOSS หากต้องการขึ้น Play Store ต้องปรับสิทธิ์และใช้ `<queries>` เจาะจงแทน

## ⚠️ ข้อจำกัด / Limitations

- Split APK (`.xapk` / `.apks` / `.apkm`) แตกไฟล์ `base.apk` ออกมาวิเคราะห์ ไม่ได้ตรวจโค้ดใน split config อื่น ๆ
- การสแกนสตริงเป็น heuristic — อ่านไฟล์ dex/assets แบบจำกัด 24MB เพื่อกันไฟล์ก่อกวน ผลบวกปลอมเป็นไปได้ จึงกำหนดความรุนแรงไว้ต่ำ
- อ่านไฟล์ APK ของแอปที่ติดตั้งแล้วไม่ได้ในบางเครื่อง → ระบบจะ fallback ไปวิเคราะห์จาก metadata ของระบบอย่างอัตโนมัติ
- VirusTotal อัปโหลดต่อครั้งต้องรอ poll ~15–60 วินาที หากเกินเวลาจะแจ้งให้กดตรวจใหม่ภายหลัง (แอปใช้ hash เดิมดึงผลกลับมา)

## 🏗 โครงสร้าง / Architecture

```
app/src/main/java/com/apkguard/app/
├── domain/          # Kotlin ล้วน ทดสอบได้ ไม่พึ่ง Android
│   ├── model/       # ScanReport, Finding, Verdict, ...
│   └── scanner/     # PermissionRiskCatalog, InstallerCatalog, ManifestXmlAnalyzer,
│                    # ScoringEngine, ApkStaticAnalyzer, StringsAnalyzer, VtSeverityMapper
├── data/
│   ├── apk/         # ApkFileParser (apk-parser), ApkSigningBlockReader (v2/v3/v3.1), SplitApkExtractor
│   ├── installed/   # InstalledAppProvider (PackageManager)
│   ├── vt/          # VirusTotal Retrofit client + DTOs
│   ├── settings/    # DataStore + KeystoreCipher (AES-256-GCM สำหรับ API key)
│   └── share/       # ReportFormatter (Text/MD/JSON) + ReportShareManager (PNG card + FileProvider)
└── ui/              # Jetpack Compose (Material 3) + ScanController (Pure Kotlin) + ScanViewModel
```

**เทคโนโลยี**: Kotlin 2.2, Jetpack Compose (Material 3), MVVM + ScanController + StateFlow, Retrofit + kotlinx.serialization, DataStore + Android Keystore, minSdk 26 / targetSdk 35

## 🔒 ความเป็นส่วนตัว / Privacy

- การวิเคราะห์ทั้งหมดทำงานบนเครื่อง
- ไม่มีการเก็บประวัติ/ฐานข้อมูล, ไม่มี analytics/โฆษณา/tracker, ล้างไฟล์ชั่วคราวใน cache อัตโนมัติ
- ข้อมูลออกจากเครื่องเฉพาะเมื่อผู้ใช้กด “ตรวจกับ VirusTotal” หรือ “ทดสอบ key” — โดยส่ง hash ก่อนเสมอ และอัปโหลดไฟล์เมื่อผู้ใช้ยืนยันเท่านั้น

---

Made with APK Guard — ตรวจก่อนติดตั้ง
