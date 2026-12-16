package org.splify2.steerui

import android.util.Size
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.CameraState
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.TorchState
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Observer
import androidx.lifecycle.compose.LocalLifecycleOwner
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

@Composable
internal fun QrScanner(dismiss: () -> Unit, pick: () -> Unit, found: (QrCode) -> Unit, failed: () -> Unit) {
    // All exits compete on the main thread. Ignore queued results after close,
    // a switch to the document picker, or disposal during camera initialization.
    val active = remember { AtomicBoolean(true) }
    fun finish(action: () -> Unit) {
        if (active.compareAndSet(true, false)) action()
    }
    Dialog(onDismissRequest = { finish(dismiss) }, properties = DialogProperties(
        usePlatformDefaultWidth = false, decorFitsSystemWindows = false,
        securePolicy = SecureFlagPolicy.SecureOn)) {
        val context = LocalContext.current
        val owner = LocalLifecycleOwner.current
        val view = remember { PreviewView(context).apply {
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
        } }
        var camera by remember { mutableStateOf<Camera?>(null) }
        var torch by remember { mutableStateOf(false) }

        DisposableEffect(view, owner) {
            val main = context.mainExecutor
            val executor = Executors.newSingleThreadExecutor()
            val preview = Preview.Builder().build()
            val analysis = ImageAnalysis.Builder()
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .setOutputImageFormat(ImageAnalysis.OUTPUT_IMAGE_FORMAT_YUV_420_888)
                .setResolutionSelector(ResolutionSelector.Builder().setResolutionStrategy(
                    ResolutionStrategy(Size(1280, 720), ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER)
                ).build()).build()
            var provider: ProcessCameraProvider? = null
            val state = Observer<CameraState> { if (it.error != null) finish(failed) }
            val light = Observer<Int> { torch = it == TorchState.ON }
            analysis.setAnalyzer(executor) { image ->
                try {
                    if (active.get()) {
                        val y = image.planes[0]
                        val code = decodeQrFrame(y.buffer, image.width, image.height, y.rowStride, y.pixelStride)
                        if (code != null) main.execute { finish { found(code) } }
                    }
                } catch (_: Exception) {
                    main.execute { finish(failed) }
                } finally { image.close() }
            }
            try {
                val future = ProcessCameraProvider.getInstance(context)
                future.addListener({
                    if (!active.get()) return@addListener
                    try {
                        val source = future.get()
                        provider = source
                        val selector = if (source.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA))
                            CameraSelector.DEFAULT_BACK_CAMERA else CameraSelector.DEFAULT_FRONT_CAMERA
                        preview.setSurfaceProvider(view.surfaceProvider)
                        val bound = source.bindToLifecycle(owner, selector, preview, analysis)
                        camera = bound
                        bound.cameraInfo.cameraState.observe(owner, state)
                        bound.cameraInfo.torchState.observe(owner, light)
                    } catch (_: Exception) { finish(failed) }
                }, main)
            } catch (_: Exception) { finish(failed) }
            onDispose {
                active.set(false)
                camera?.cameraInfo?.cameraState?.removeObserver(state)
                camera?.cameraInfo?.torchState?.removeObserver(light)
                analysis.clearAnalyzer()
                provider?.unbind(preview, analysis)
                executor.shutdown()
            }
        }

        Box(Modifier.fillMaxSize().background(Color.Black)) {
            AndroidView(factory = { view }, modifier = Modifier.fillMaxSize())
            Column(Modifier.fillMaxSize().safeDrawingPadding().padding(An.block),
                horizontalAlignment = Alignment.CenterHorizontally) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Button("Закрыть", tone = Tone.Secondary) { finish(dismiss) }
                    val current = camera
                    if (current != null && current.cameraInfo.hasFlashUnit()) {
                        Button(if (torch) "Выключить вспышку" else "Вспышка",
                            tone = if (torch) Tone.Primary else Tone.Secondary) {
                            current.cameraControl.enableTorch(!torch)
                        }
                    }
                }
                Box(Modifier.weight(1f).fillMaxWidth().padding(An.block), contentAlignment = Alignment.Center) {
                    Box(Modifier.widthIn(max = 360.dp).aspectRatio(1f)
                        .border(2.dp, Color.White, An.card))
                }
                Label("Поместите QR-код в рамку", Modifier.background(colors.scrim, An.control)
                    .padding(horizontal = 12.dp, vertical = 6.dp), type.small, Color.White, center = true)
                Spacer(Modifier.height(12.dp))
                Button("Из изображения", tone = Tone.Secondary) { finish(pick) }
            }
        }
    }
}
