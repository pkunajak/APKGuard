package com.apkguard.app.data.apk

import com.apkguard.app.domain.model.CertificateInfo
import java.io.ByteArrayInputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Reads the APK Signing Block (the region right before the ZIP central directory)
 * to detect v2/v3/v3.1 signature schemes and extract X.509 signing certificates.
 * Implemented on raw bytes so we do not depend on any external signing library.
 */
object ApkSigningBlockReader {

    private val MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)
    private const val V2_BLOCK_ID = 0x7109871aL
    private const val V3_BLOCK_ID = 0xf05368c0L
    private const val V31_BLOCK_ID = 0x1b93ad61L
    private const val MAX_PAIR_VALUE_BYTES = 4 * 1024 * 1024

    data class Schemes(
        val hasV2: Boolean,
        val hasV3: Boolean,
        val certificates: List<CertificateInfo> = emptyList(),
    )

    fun read(file: File): Schemes = try {
        RandomAccessFile(file, "r").use { raf -> read(raf) }
    } catch (_: Exception) {
        Schemes(hasV2 = false, hasV3 = false)
    }

    private fun read(raf: RandomAccessFile): Schemes {
        val length = raf.length()
        if (length < 22L) return Schemes(false, false)

        // 1) Locate the End Of Central Directory record by scanning backwards and checking
        //    that the trailing comment length matches the remaining bytes in the file.
        val searchLen = minOf(length, 65557L).toInt()
        raf.seek(length - searchLen)
        val tail = ByteArray(searchLen)
        raf.readFully(tail)

        var eocdIdx = -1
        var cdOffset = -1L
        var i = tail.size - 22
        val cdSig = ByteArray(4)
        while (i >= 0) {
            if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4b.toByte() &&
                tail[i + 2] == 0x05.toByte() && tail[i + 3] == 0x06.toByte()
            ) {
                val commentLen = readU16Le(tail, i + 20)
                if (i + 22 + commentLen == tail.size) {
                    val candidateCdOffset = readU32Le(tail, i + 16)
                    if (candidateCdOffset in 32L..(length - 4L)) {
                        raf.seek(candidateCdOffset)
                        raf.readFully(cdSig)
                        if (cdSig[0] == 0x50.toByte() && cdSig[1] == 0x4b.toByte() &&
                            cdSig[2] == 0x01.toByte() && cdSig[3] == 0x02.toByte()
                        ) {
                            eocdIdx = i
                            cdOffset = candidateCdOffset
                            break
                        }
                    }
                }
            }
            i--
        }
        if (eocdIdx < 0 || cdOffset < 32L) return Schemes(false, false)

        // 2) The signing block footer sits immediately before the central directory:
        //    [block size u64][magic "APK Sig Block 42" (16 bytes)] ending at cdOffset.
        //    blockSize covers everything after the leading 8-byte size field up to cdOffset.
        raf.seek(cdOffset - 24L)
        val footer = ByteArray(24)
        raf.readFully(footer)
        val blockSize = readU64Le(footer, 0)
        val magicOk = (0 until 16).all { footer[8 + it] == MAGIC[it] }
        if (!magicOk || blockSize < 24L || blockSize > cdOffset - 8L) return Schemes(false, false)

        val leadingPos = cdOffset - blockSize - 8L
        raf.seek(leadingPos)
        val leadingBuf = ByteArray(8)
        raf.readFully(leadingBuf)
        val leadingSize = readU64Le(leadingBuf, 0)
        if (leadingSize != blockSize) return Schemes(false, false)

        // 3) Walk the ID-value pairs from right after the leading size field.
        var pos = cdOffset - blockSize
        val end = cdOffset - 24L
        var hasV2 = false
        var hasV3 = false
        val certs = mutableListOf<CertificateInfo>()
        val header = ByteArray(12)

        while (pos + 12L <= end) {
            raf.seek(pos)
            raf.readFully(header)
            val pairLen = readU64Le(header, 0)
            if (pairLen < 4L || pos + 8L + pairLen > end) break

            val id = readU32Le(header, 8)
            val isV2 = id == V2_BLOCK_ID
            val isV3 = id == V3_BLOCK_ID || id == V31_BLOCK_ID
            if (isV2) hasV2 = true
            if (isV3) hasV3 = true

            if (isV2 || isV3) {
                val valueLen = pairLen - 4L
                if (valueLen in 1L..MAX_PAIR_VALUE_BYTES.toLong()) {
                    val valueBytes = ByteArray(valueLen.toInt())
                    raf.readFully(valueBytes)
                    certs += extractCertificatesFromSchemeBlock(valueBytes)
                }
            }
            pos += 8L + pairLen
        }

        val uniqueCerts = certs.distinctBy { it.sha256 ?: "${it.subject}|${it.issuer}" }
        return Schemes(hasV2 = hasV2, hasV3 = hasV3, certificates = uniqueCerts)
    }

    /**
     * Parses length-prefixed signer -> signedData -> digests -> certificates from a
     * v2, v3, or v3.1 signing block value.
     */
    private fun extractCertificatesFromSchemeBlock(blockValue: ByteArray): List<CertificateInfo> = try {
        val factory = CertificateFactory.getInstance("X.509")
        val out = mutableListOf<CertificateInfo>()
        val root = ByteBuffer.wrap(blockValue).order(ByteOrder.LITTLE_ENDIAN)
        val signersBuf = readLengthPrefixedSlice(root) ?: return emptyList()

        while (signersBuf.hasRemaining()) {
            val signerBuf = readLengthPrefixedSlice(signersBuf) ?: break
            val signedDataBuf = readLengthPrefixedSlice(signerBuf) ?: continue
            // Skip digests sequence
            readLengthPrefixedSlice(signedDataBuf) ?: continue
            val certsBuf = readLengthPrefixedSlice(signedDataBuf) ?: continue
            while (certsBuf.hasRemaining()) {
                val certBuf = readLengthPrefixedSlice(certsBuf) ?: break
                val der = ByteArray(certBuf.remaining())
                certBuf.get(der)
                val x509 = runCatching {
                    factory.generateCertificate(ByteArrayInputStream(der)) as? X509Certificate
                }.getOrNull()
                if (x509 != null) {
                    out += x509.toCertificateInfo()
                }
            }
        }
        out
    } catch (_: Exception) {
        emptyList()
    }

    private fun readLengthPrefixedSlice(buf: ByteBuffer): ByteBuffer? {
        if (buf.remaining() < 4) return null
        val len = buf.getInt()
        if (len < 0 || len > buf.remaining()) return null
        val slice = buf.slice().order(ByteOrder.LITTLE_ENDIAN)
        slice.limit(len)
        buf.position(buf.position() + len)
        return slice
    }

    private fun readU16Le(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xff) or ((b[off + 1].toInt() and 0xff) shl 8)

    private fun readU32Le(b: ByteArray, off: Int): Long {
        var v = 0L
        for (i in 0 until 4) v = v or ((b[off + i].toLong() and 0xff) shl (8 * i))
        return v
    }

    private fun readU64Le(b: ByteArray, off: Int): Long {
        var v = 0L
        for (i in 0 until 8) v = v or ((b[off + i].toLong() and 0xff) shl (8 * i))
        return v
    }
}
