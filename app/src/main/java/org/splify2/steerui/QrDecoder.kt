package org.splify2.steerui

import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.Result
import com.google.zxing.ResultMetadataType
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.nio.ByteBuffer

// No result means keep scanning. A structured append fragment stops the camera
// like any other QR, but its partial payload must never reach an importer.
internal class QrCode(result: Result) {
    val text: String? = if (result.resultMetadata?.containsKey(ResultMetadataType.STRUCTURED_APPEND_SEQUENCE) == true)
        null else result.text
}

private val qrHints = mapOf(DecodeHintType.TRY_HARDER to true)

private fun decodeQr(source: LuminanceSource, rotate: Boolean): QrCode? {
    val reader = QRCodeReader()
    for (inverted in listOf(false, true)) {
        val image = BinaryBitmap(HybridBinarizer(if (inverted) source.invert() else source))
        // BinaryBitmap caches the thresholded matrix. Rotate that small bit array
        // instead of allocating four full-size copies of a screenshot.
        val matrix = try { image.blackMatrix } catch (_: ReaderException) { continue }
        repeat(if (rotate) 4 else 1) { turn ->
            if (turn > 0) matrix.rotate90()
            try {
                return QrCode(reader.decode(image, qrHints))
            } catch (_: ReaderException) {
                // No readable QR at this orientation and polarity.
            }
        }
    }
    return null
}

internal fun decodeQrImage(pixels: IntArray, width: Int, height: Int): QrCode? =
    decodeQr(RGBLuminanceSource(width, height, pixels), rotate = true)

// CameraX YUV_420_888. Ignore row padding and the chroma planes. QRCodeReader
// locates the finder patterns in sensor coordinates, including in portrait.
internal fun decodeQrFrame(buffer: ByteBuffer, width: Int, height: Int,
                           rowStride: Int, pixelStride: Int): QrCode? {
    val plane = buffer.duplicate()
    val start = plane.position()
    val y = ByteArray(width * height)
    try {
        for (row in 0 until height) {
            val offset = start + row * rowStride
            if (pixelStride == 1) {
                plane.position(offset)
                plane.get(y, row * width, width)
            } else {
                for (col in 0 until width) y[row * width + col] = plane.get(offset + col * pixelStride)
            }
        }
        return decodeQr(PlanarYUVLuminanceSource(y, width, height, 0, 0, width, height, false), rotate = false)
    } finally { y.fill(0) }
}
