package org.splify2.steerui

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.Result
import com.google.zxing.ResultMetadataType
import com.google.zxing.qrcode.QRCodeWriter
import java.nio.ByteBuffer
import org.junit.Assert.*
import org.junit.Test

class QrDecoderTest {
    private val payload = "vless://00000000-0000-0000-0000-000000000001@h.example:443#Москва"
    private val qr = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, 350, 510,
        mapOf(EncodeHintType.CHARACTER_SET to "UTF-8"))

    @Test fun screenshotInBothPolaritiesAndAllOrientations() {
        repeat(4) {
            val w = qr.width
            val h = qr.height
            for (inverted in listOf(false, true)) {
                val pixels = IntArray(w * h) { i ->
                    if (qr[i % w, i / w] xor inverted) 0xff000000.toInt() else 0xffffffff.toInt()
                }
                assertEquals(payload, decodeQrImage(pixels, w, h)?.text)
            }
            qr.rotate90()
        }
    }

    @Test fun cameraHonorsOffsetRowPaddingAndPixelStride() {
        qr.rotate90()
        val w = qr.width
        val h = qr.height
        for (step in 1..2) {
            val stride = step * w + 19
            val buffer = ByteBuffer.allocateDirect(3 + h * stride)
            buffer.position(3)
            for (row in 0 until h) for (col in 0 until w)
                buffer.put(3 + row * stride + col * step, (if (qr[col, row]) 0 else 255).toByte())
            assertEquals(payload, decodeQrFrame(buffer, w, h, stride, step)?.text)
            assertEquals(3, buffer.position())
        }
    }

    @Test fun blankImageIsNotACode() {
        assertNull(decodeQrImage(IntArray(160 * 120) { -1 }, 160, 120))
    }

    @Test fun structuredAppendDoesNotExposePartialText() {
        val fragment = Result("vpn://fragment", null, null, BarcodeFormat.QR_CODE)
        fragment.putMetadata(ResultMetadataType.STRUCTURED_APPEND_SEQUENCE, 1)
        assertNull(QrCode(fragment).text)
    }
}
