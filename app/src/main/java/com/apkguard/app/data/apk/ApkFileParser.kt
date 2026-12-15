package com.apkguard.app.data.apk

import com.apkguard.app.domain.model.ApkStructureInfo
import com.apkguard.app.domain.model.CertificateInfo
import com.apkguard.app.domain.model.ManifestSecuritySignals
import com.apkguard.app.domain.model.SignatureInfo
import com.apkguard.app.domain.model.StringsScanResult
import com.apkguard.app.domain.scanner.ManifestXmlAnalyzer
import com.apkguard.app.domain.scanner.StringsAnalyzer
import com.apkguard.app.ui.ApkParserGateway
import net.dongliu.apk.parser.ApkFile
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipFile

/**
 * Parses standalone .apk files: manifest metadata (via apk-parser), v1 certificates,
 * v2/v3 signing schemes, embedded strings and the file hash.
 */
class ApkFileParser : ApkParserGateway {

    class ApkParseException(message: String, cause: Throwable? = null) : Exception(message, cause)

    data class ManifestInfo(
        val packageName: String?,
        val label: String?,
        val versionName: String?,
        val versionCode: Long?,
        val minSdk: Int?,
        val targetSdk: Int?,
        val permissions: List<String>,
        val security: ManifestSecuritySignals? = null,
    )

    override fun parseManifest(file: File): ManifestInfo = try {
        ApkFile(file).use { apk ->
            val meta = apk.apkMeta
            val xml = runCatching { apk.manifestXml }.getOrNull()
            ManifestInfo(
                packageName = meta.packageName,
                label = meta.label,
                versionName = meta.versionName,
                versionCode = meta.versionCode,
                // apk-parser returns the SDK fields as raw strings (e.g. "21")
                minSdk = meta.minSdkVersion?.toIntOrNull(),
                targetSdk = meta.targetSdkVersion?.toIntOrNull(),
                permissions = meta.usesPermissions.orEmpty().distinct(),
                security = ManifestXmlAnalyzer.parse(xml),
            )
        }
    } catch (e: Exception) {
        throw ApkParseException("Cannot parse APK manifest", e)
    }

    override fun parseManifestSecurity(file: File): ManifestSecuritySignals? = try {
        ApkFile(file).use { apk ->
            val xml = runCatching { apk.manifestXml }.getOrNull()
            ManifestXmlAnalyzer.parse(xml)
        }
    } catch (_: Exception) {
        null
    }

    /** Streams the file so multi-hundred-MB APKs do not blow the heap. */
    override fun sha256(file: File): String? = try {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { ins ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val read = ins.read(buf)
                if (read < 0) break
                digest.update(buf, 0, read)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    } catch (_: Exception) {
        null
    }

    override fun readSignature(file: File): SignatureInfo {
        val v1Certs = readV1Certificates(file)
        val schemes = ApkSigningBlockReader.read(file)
        val combinedCerts = (v1Certs + schemes.certificates)
            .distinctBy { it.sha256 ?: "${it.subject}|${it.issuer}" }
        return SignatureInfo(
            hasV1 = v1Certs.isNotEmpty(),
            hasV2 = schemes.hasV2,
            hasV3 = schemes.hasV3,
            certificates = combinedCerts,
            schemesKnown = true,
        )
    }

    companion object {
        private val PACKER_SIGNATURES = listOf(
            "libjiagu",
            "libSecShell",
            "libDexHelper",
            "libsecexe",
            "libshell",
            "libtup",
            "libbaiduprotect",
            "libnqshield",
            "libegis",
            "libprotectClass",
            "ijiami",
            "dexprotector",
            "0OO00l111l1l",
        )

        fun hasV1Signature(file: File): Boolean = try {
            ZipFile(file).use { zip ->
                zip.entries().asSequence().any { isSignatureBlock(it.name) }
            }
        } catch (_: Exception) {
            false
        }

        private fun isSignatureBlock(name: String): Boolean {
            val upper = name.uppercase()
            return upper.startsWith("META-INF/") &&
                (upper.endsWith(".RSA") || upper.endsWith(".DSA") || upper.endsWith(".EC"))
        }
    }

    private fun readV1Certificates(file: File): List<CertificateInfo> = try {
        ZipFile(file).use { zip ->
            val factory = CertificateFactory.getInstance("X.509")
            zip.entries().asSequence()
                .filter { isSignatureBlock(it.name) }
                .flatMap { entry ->
                    zip.getInputStream(entry).use { ins ->
                        runCatching { factory.generateCertificates(ins) }
                            .getOrDefault(emptySet())
                            .asSequence()
                    }
                }
                .filterIsInstance<X509Certificate>()
                .map { it.toCertificateInfo() }
                .toList()
        }
    } catch (_: Exception) {
        emptyList()
    }

        // isSignatureBlock moved to companion object

    /**
     * Scans DEX files and assets for URLs / raw IPs / suspicious keywords.
     * Bounded: at most [perEntryBudgetBytes] per zip entry and [totalBudgetBytes] overall,
     * so hostile APKs cannot stall the scan.
     */
    override fun scanStrings(
        file: File,
        perEntryBudgetBytes: Long,
        totalBudgetBytes: Long,
    ): StringsScanResult = try {
        val builder = StringBuilder()
        ZipFile(file).use { zip ->
            var remaining = totalBudgetBytes
            val entries = zip.entries().asSequence()
                .filter { it.name.endsWith(".dex") || it.name.startsWith("assets/") }
                .toList()
            for (entry in entries) {
                if (remaining <= 0) break
                if (entry.isDirectory || entry.size == 0L) continue
                val readLimit = if (entry.size > 0L) {
                    minOf(entry.size, perEntryBudgetBytes, remaining)
                } else {
                    minOf(perEntryBudgetBytes, remaining)
                }
                if (readLimit <= 0) continue
                val actualRead = zip.getInputStream(entry).use { ins ->
                    copyBounded(ins, readLimit) { chunk -> builder.append(chunk) }
                }
                builder.append('\n')
                remaining -= actualRead
            }
        }
        StringsAnalyzer.analyze(builder.toString())
    } catch (_: Exception) {
        StringsScanResult(urls = emptyList(), rawIps = emptyList(), keywordHits = emptyList())
    }

    override fun countDexFiles(file: File): Int? = try {
        ZipFile(file).use { zip ->
            zip.entries().asSequence().count { Regex("classes\\d*\\.dex").matches(it.name) }
        }
    } catch (_: Exception) {
        null
    }

    /**
     * Inspects ZIP entry names (no decompression) for embedded executables in assets/raw,
     * native .so libraries, and known APK packer artifacts.
     */
    override fun inspectStructure(file: File): ApkStructureInfo = try {
        ZipFile(file).use { zip ->
            val embedded = mutableListOf<String>()
            val nativeLibs = linkedSetOf<String>()
            val packers = linkedSetOf<String>()
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                if (entry.isDirectory) continue
                val name = entry.name
                val lower = name.lowercase()
                if ((lower.startsWith("assets/") || lower.startsWith("res/raw/")) &&
                    (lower.endsWith(".apk") || lower.endsWith(".dex") || lower.endsWith(".jar") || lower.endsWith(".odex"))
                ) {
                    embedded += name
                }
                if (lower.startsWith("lib/") && lower.endsWith(".so")) {
                    nativeLibs += name.substringAfterLast('/')
                }
                for (sig in PACKER_SIGNATURES) {
                    if (lower.contains(sig.lowercase())) {
                        packers += sig
                    }
                }
            }
            ApkStructureInfo(
                embeddedExecutables = embedded.sorted().take(10),
                nativeLibraries = nativeLibs.sorted().take(30),
                packerIndicators = packers.sorted(),
            )
        }
    } catch (_: Exception) {
        ApkStructureInfo()
    }

    private inline fun copyBounded(ins: InputStream, limit: Long, consumer: (String) -> Unit): Long {
        val buf = ByteArray(64 * 1024)
        var read = 0L
        while (read < limit) {
            val toRead = minOf(buf.size.toLong(), limit - read).toInt()
            val r = ins.read(buf, 0, toRead)
            if (r < 0) break
            consumer(String(buf, 0, r, Charsets.ISO_8859_1))
            read += r
        }
        return read
    }
}

internal fun X509Certificate.toCertificateInfo(): CertificateInfo = try {
    val fingerprint = MessageDigest.getInstance("SHA-256")
        .digest(encoded)
        .joinToString("") { "%02x".format(it) }
    val subjectStr = subjectX500Principal?.name ?: subjectDN.toString()
    val issuerStr = issuerX500Principal?.name ?: issuerDN.toString()
    CertificateInfo(
        subject = subjectStr,
        issuer = issuerStr,
        notBeforeMs = notBefore?.time,
        notAfterMs = notAfter?.time,
        isDebug = subjectStr.contains("CN=Android Debug", ignoreCase = true) ||
            subjectDN.toString().contains("CN=Android Debug", ignoreCase = true),
        sha256 = fingerprint,
    )
} catch (_: Exception) {
    CertificateInfo(
        subject = subjectDN.toString(),
        issuer = issuerDN.toString(),
        notBeforeMs = null,
        notAfterMs = null,
        isDebug = false,
        sha256 = null,
    )
}
