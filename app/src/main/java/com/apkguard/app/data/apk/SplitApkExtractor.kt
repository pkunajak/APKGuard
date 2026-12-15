package com.apkguard.app.data.apk

import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Extracts the base APK from split-APK bundle archives (.xapk, .apks, .apkm)
 * so the standard APK static analysis pipeline can inspect them.
 */
object SplitApkExtractor {

    val SUPPORTED_EXTENSIONS: Set<String> = setOf(".apk", ".xapk", ".apks", ".apkm")

    data class ExtractedSplit(
        val baseApk: File,
        val apkEntryCount: Int,
    )

    fun isSupportedFileName(name: String): Boolean {
        val lower = name.lowercase()
        return SUPPORTED_EXTENSIONS.any { lower.endsWith(it) }
    }

    fun isSplitArchiveName(name: String): Boolean {
        val lower = name.lowercase()
        return lower.endsWith(".xapk") || lower.endsWith(".apks") || lower.endsWith(".apkm")
    }

    fun extractBaseApk(
        archiveFile: File,
        outputFile: File,
        maxExtractBytes: Long = 512L * 1024 * 1024,
    ): ExtractedSplit? = try {
        ZipFile(archiveFile).use { zip ->
            val apkEntries = zip.entries().asSequence()
                .filter { !it.isDirectory }
                .filter { !it.name.startsWith("__MACOSX/", ignoreCase = true) }
                .filter { it.name.lowercase().endsWith(".apk") }
                .toList()

            val baseEntry = selectBaseEntry(apkEntries) ?: return null
            if (baseEntry.size > maxExtractBytes) return null

            zip.getInputStream(baseEntry).use { ins ->
                outputFile.outputStream().use { out ->
                    val buf = ByteArray(64 * 1024)
                    var copied = 0L
                    while (true) {
                        val read = ins.read(buf)
                        if (read < 0) break
                        copied += read
                        if (copied > maxExtractBytes) return null
                        out.write(buf, 0, read)
                    }
                }
            }
            ExtractedSplit(baseApk = outputFile, apkEntryCount = apkEntries.size)
        }
    } catch (_: Exception) {
        null
    }

    private fun selectBaseEntry(entries: List<ZipEntry>): ZipEntry? {
        if (entries.isEmpty()) return null
        entries.firstOrNull { entry ->
            val baseName = entry.name.substringAfterLast('/').lowercase()
            baseName == "base.apk" || baseName == "base-master.apk"
        }?.let { return it }

        val nonSplitConfigs = entries.filter { entry ->
            val baseName = entry.name.substringAfterLast('/').lowercase()
            !baseName.startsWith("split_config.") &&
                !baseName.startsWith("config.") &&
                !baseName.contains("split_")
        }
        if (nonSplitConfigs.isNotEmpty()) {
            return nonSplitConfigs.maxByOrNull { it.size }
        }
        return entries.maxByOrNull { it.size }
    }
}
