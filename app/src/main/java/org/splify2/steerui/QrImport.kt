package org.splify2.steerui

import android.Manifest
import android.content.ContentResolver
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.ImageDecoder
import android.net.Uri
import android.provider.Settings as AndroidSettings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext

private fun readImage(resolver: ContentResolver, uri: Uri): QrCode? {
    require(uri.scheme == ContentResolver.SCHEME_CONTENT)
    val source = ImageDecoder.createSource(resolver, uri)
    val bitmap = ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
        val w = info.size.width
        val h = info.size.height
        val edge = maxOf(w, h)
        if (edge > 2048) {
            fun scale(n: Int) = (2048L * n / edge).toInt().coerceAtLeast(1)
            decoder.setTargetSize(scale(w), scale(h))
        }
    }
    val w = bitmap.width
    val h = bitmap.height
    val pixels = IntArray(w * h)
    try {
        try { bitmap.getPixels(pixels, 0, w, 0, 0, w, h) } finally { bitmap.recycle() }
        return decodeQrImage(pixels, w, h)
    } finally { pixels.fill(0) }
}

@Composable
internal fun QrActions(read: (() -> QrCode?) -> Unit, error: (String) -> Unit) {
    val context = LocalContext.current
    var scanning by rememberSaveable { mutableStateOf(false) }
    var denied by remember { mutableStateOf(false) }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        denied = !granted
        scanning = granted
    }
    val image = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) read { readImage(context.contentResolver, uri) }
    }
    fun pick() {
        scanning = false
        try { image.launch(arrayOf("image/*")) }
        catch (_: Exception) { error("Не удалось открыть выбор изображения") }
    }

    Row(horizontalArrangement = Arrangement.spacedBy(An.inline)) {
        Button("Сканировать QR", Modifier.weight(1f), Tone.Secondary) {
            denied = false
            if (context.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
                scanning = true
            else try { permission.launch(Manifest.permission.CAMERA) }
            catch (_: Exception) { denied = true }
        }
        Button("QR из изображения", Modifier.weight(1f), Tone.Secondary) { pick() }
    }
    if (denied) {
        Hint("Нет доступа к камере. Разрешите его в настройках приложения или выберите изображение")
        Button("Открыть настройки", Modifier.fillMaxWidth(), Tone.Secondary) {
            try {
                context.startActivity(Intent(AndroidSettings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.fromParts("package", context.packageName, null)))
            } catch (_: Exception) { error("Откройте настройки Android → Приложения → SteerUI → Разрешения") }
        }
    }
    if (scanning) QrScanner(dismiss = { scanning = false }, pick = { pick() }, found = { code ->
        scanning = false
        read { code }
    }, failed = {
        scanning = false
        error("Камера недоступна. Закройте другие приложения камеры или выберите изображение")
    })
}
