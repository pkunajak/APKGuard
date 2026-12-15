package com.apkguard.app.data.share

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.text.Layout
import android.text.StaticLayout
import android.text.TextPaint
import android.text.TextUtils
import androidx.core.content.FileProvider
import com.apkguard.app.domain.model.ScanReport
import com.apkguard.app.domain.model.Verdict
import com.apkguard.app.domain.scanner.ScoringEngine
import com.apkguard.app.ui.ReportShareGateway
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Builds and shares scan reports as plain text, Markdown, JSON, or a rendered PNG card.
 * The card is drawn with android.graphics (not a Compose hierarchy) so it can be
 * generated from anywhere, including outside composition.
 */
class ReportShareManager(private val context: Context) : ReportShareGateway {

    override fun shareText(report: ScanReport, isThai: Boolean) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, buildText(report, isThai))
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(Intent.createChooser(intent, null).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }

    override fun shareImage(report: ScanReport, isThai: Boolean) {
        val file = runCatching { renderCard(report, isThai) }.getOrNull() ?: return
        shareFile(file, "image/png")
    }

    override fun shareMarkdown(report: ScanReport, isThai: Boolean) {
        val dir = File(context.cacheDir, "shared").apply { mkdirs() }
        val file = File(dir, "apk_guard_report.md")
        runCatching { file.writeText(ReportFormatter.toMarkdown(report, isThai), Charsets.UTF_8) }
            .onSuccess { shareFile(file, "text/markdown") }
    }

    override fun shareJson(report: ScanReport) {
        val dir = File(context.cacheDir, "shared").apply { mkdirs() }
        val file = File(dir, "apk_guard_report.json")
        runCatching { file.writeText(ReportFormatter.toJson(report), Charsets.UTF_8) }
            .onSuccess { shareFile(file, "application/json") }
    }

    private fun shareFile(file: File, mimeType: String) {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mimeType
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(intent, null).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }

    fun buildText(report: ScanReport, isThai: Boolean): String =
        ReportFormatter.toPlainText(report, isThai)

    // ---------------------------------------------------------------- card

    private val cardWidth = 1080
    private val cardHeight = 1440
    private val padding = 72f

    private fun verdictColor(verdict: Verdict): Int = when (verdict) {
        Verdict.SAFE -> Color.rgb(0x17, 0x72, 0x45)
        Verdict.SUSPICIOUS -> Color.rgb(0xB3, 0x6A, 0x00)
        Verdict.DANGEROUS -> Color.rgb(0xA3, 0x16, 0x21)
    }

    private fun renderCard(report: ScanReport, isThai: Boolean): File {
        val locale = if (isThai) Locale("th") else Locale.ENGLISH
        val bitmap = Bitmap.createBitmap(cardWidth, cardHeight, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        canvas.drawColor(verdictColor(report.verdict))

        val white = { alpha: Int -> Color.argb(alpha, 0xFF, 0xFF, 0xFF) }
        val footerTopY = cardHeight - padding - 72f
        var y = padding

        // Brand
        y += drawText(canvas, "APK Guard", padding, y, textPaint(white(200), 44f))

        // App name + package (capped to 2 lines each so long names never overflow)
        y += 36f
        y += drawBlock(
            canvas,
            report.identity.appName ?: "?",
            padding,
            y,
            textPaint(white(255), 76f, bold = true),
            maxLines = 2,
        )
        report.identity.packageName?.let {
            y += drawBlock(canvas, it, padding, y, textPaint(white(210), 40f), maxLines = 2)
        }

        // Verdict + score
        y += 48f
        y += drawBlock(
            canvas,
            ReportFormatter.verdictText(report.verdict).resolve(isThai),
            padding,
            y,
            textPaint(white(255), 140f, bold = true),
            maxLines = 1,
        )
        y += drawText(canvas, " ${report.score}/100", padding, y, textPaint(white(230), 64f))
        y += drawText(
            canvas,
            label(isThai, "คะแนนความเสี่ยง", "Risk score"),
            padding,
            y + 8f,
            textPaint(white(200), 40f),
        )

        // Findings — stop cleanly before overlapping the footer
        y += 64f
        val vtReserve = if (report.vt != null) 88f else 0f
        val findingsLimitY = footerTopY - vtReserve - 64f
        val notable = ScoringEngine.topFindings(report.findings, count = Int.MAX_VALUE)
        if (notable.isEmpty()) {
            drawBlock(
                canvas,
                label(isThai, "ไม่พบสิ่งผิดปกติจากการตรวจบนเครื่อง", "Nothing suspicious found on-device"),
                padding,
                y,
                textPaint(white(240), 44f),
                maxLines = 2,
            )
        } else {
            var shown = 0
            for (f in notable.take(4)) {
                val layout = buildLayout("•  ${f.title.resolve(isThai)}", textPaint(white(245), 42f), maxLines = 2)
                if (y + layout.height > findingsLimitY) break
                drawLayout(canvas, layout, padding, y)
                y += layout.height + 24f
                shown++
            }
            val rest = notable.size - shown
            if (rest > 0 && y + 54f <= footerTopY - vtReserve) {
                y += drawBlock(
                    canvas,
                    label(isThai, "และอีก $rest รายการ", "+ $rest more"),
                    padding,
                    y,
                    textPaint(white(220), 40f),
                    maxLines = 1,
                )
            }
        }
        report.vt?.let { vt ->
            if (y + 64f <= footerTopY) {
                y += 16f
                drawBlock(
                    canvas,
                    "VirusTotal: ${vt.malicious}/${vt.totalEngines}",
                    padding,
                    y,
                    textPaint(white(240), 44f),
                    maxLines = 1,
                )
            }
        }

        // Footer
        val date = SimpleDateFormat.getDateTimeInstance(SimpleDateFormat.SHORT, SimpleDateFormat.SHORT, locale)
            .format(Date(report.scannedAtMs))
        val footerPaint = textPaint(white(190), 36f)
        canvas.drawText(date, padding, cardHeight - padding, footerPaint)
        canvas.drawText(
            "APK Guard",
            cardWidth - padding - footerPaint.measureText("APK Guard"),
            cardHeight - padding,
            footerPaint,
        )

        val dir = File(context.cacheDir, "shared").apply { mkdirs() }
        val file = File(dir, "apk_guard_report.png")
        file.outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
        bitmap.recycle()
        return file
    }

    private fun textPaint(color: Int, size: Float, bold: Boolean = false) = TextPaint().apply {
        this.color = color
        this.textSize = size
        isAntiAlias = true
        isFakeBoldText = bold
    }

    private fun drawText(canvas: Canvas, text: String, x: Float, y: Float, paint: TextPaint): Float {
        val baseline = y + paint.textSize
        canvas.drawText(text, x, baseline, paint)
        return paint.textSize + 14f
    }

    private fun buildLayout(text: String, paint: TextPaint, maxLines: Int): StaticLayout {
        val width = (cardWidth - 2 * padding).toInt()
        return StaticLayout.Builder.obtain(text, 0, text.length, paint, width)
            .setAlignment(Layout.Alignment.ALIGN_NORMAL)
            .setLineSpacing(0f, 1.15f)
            .setIncludePad(false)
            .setMaxLines(maxLines)
            .setEllipsize(TextUtils.TruncateAt.END)
            .build()
    }

    private fun drawLayout(canvas: Canvas, layout: StaticLayout, x: Float, y: Float) {
        canvas.save()
        canvas.translate(x, y)
        layout.draw(canvas)
        canvas.restore()
    }

    /** Draws wrapped text and returns the consumed height. */
    private fun drawBlock(
        canvas: Canvas,
        text: String,
        x: Float,
        y: Float,
        paint: TextPaint,
        maxLines: Int = 3,
    ): Float {
        val layout = buildLayout(text, paint, maxLines)
        drawLayout(canvas, layout, x, y)
        return layout.height + 22f
    }

    private fun label(isThai: Boolean, th: String, en: String) = if (isThai) th else en
}
