package org.hush.client

import android.app.Activity
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.Image
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.SystemClock
import android.util.DisplayMetrics
import android.util.Size
import android.view.Display
import android.widget.Toast
import java.nio.ByteBuffer

class ScreenService : Service() {
    private external fun screenOpened()
    private external fun screenPicture(pixels: ByteBuffer, width: Int, height: Int, stride: Int)
    private external fun screenClosed()

    private val thread = HandlerThread("hush-screen")
    private lateinit var handler: Handler
    private var projection: MediaProjection? = null
    private var display: VirtualDisplay? = null
    private var reader: ImageReader? = null
    private var newest: Image? = null
    private var shownAt = 0L
    private var isWaiting = false

    private val turns = object : DisplayManager.DisplayListener {
        override fun onDisplayAdded(id: Int) = Unit
        override fun onDisplayRemoved(id: Int) = Unit
        override fun onDisplayChanged(id: Int) {
            if (id == Display.DEFAULT_DISPLAY) fit(wholeScreen())
        }
    }

    private val show = Runnable {
        isWaiting = false
        shownAt = SystemClock.uptimeMillis()
        newest?.use { image ->
            val plane = image.planes[0]
            screenPicture(plane.buffer, image.width, image.height, plane.rowStride)
        }
        newest = null
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val kind = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
        } else {
            0
        }
        if (!goToForeground(NOTIFICATION, "Everyone in the call sees your screen", kind)) {
            stopSelf()
            return START_NOT_STICKY
        }
        val consent = intent?.let(::consentIn)
        if (projection == null && (consent == null || !open(consent))) stopSelf()
        return START_NOT_STICKY
    }

    private fun consentIn(intent: Intent): Intent? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(CONSENT, Intent::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(CONSENT)
        }

    private fun open(consent: Intent): Boolean {
        try {
            val manager = getSystemService(MediaProjectionManager::class.java)
            val granted = manager.getMediaProjection(Activity.RESULT_OK, consent) ?: return false
            thread.start()
            handler = Handler(thread.looper)
            projection = granted
            granted.registerCallback(
                object : MediaProjection.Callback() {
                    override fun onStop() = stopSelf()
                    override fun onCapturedContentResize(width: Int, height: Int) =
                        fit(Size(width, height))
                },
                handler
            )
            val size = shrunk(wholeScreen())
            val first = newReader(size)
            reader = first
            val created = granted.createVirtualDisplay(
                "hush",
                size.width,
                size.height,
                resources.displayMetrics.densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                first.surface,
                null,
                handler
            ) ?: return false
            display = created
            screenOpened()
            isOpen = true
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                getSystemService(DisplayManager::class.java).registerDisplayListener(turns, handler)
            }
            Toast.makeText(this, "Open another app to show it. hush itself stays hidden.", Toast.LENGTH_LONG)
                .show()
            return true
        } catch (_: Exception) {
            return false
        }
    }

    private fun wholeScreen(): Size {
        val metrics = DisplayMetrics()
        val screen = getSystemService(DisplayManager::class.java).getDisplay(Display.DEFAULT_DISPLAY)
        @Suppress("DEPRECATION")
        screen.getRealMetrics(metrics)
        return Size(metrics.widthPixels, metrics.heightPixels)
    }

    private fun shrunk(size: Size): Size {
        val scale = minOf(1f, LONGEST_SIDE / maxOf(size.width, size.height).toFloat())
        val side = { length: Int -> maxOf(2, (length * scale).toInt()) and 1.inv() }
        return Size(side(size.width), side(size.height))
    }

    private fun fit(size: Size) {
        val wanted = shrunk(size)
        val old = reader ?: return
        if (old.width == wanted.width && old.height == wanted.height) return
        val new = newReader(wanted)
        reader = new
        display?.resize(wanted.width, wanted.height, resources.displayMetrics.densityDpi)
        display?.surface = new.surface
        newest?.close()
        newest = null
        old.close()
    }

    private fun newReader(size: Size): ImageReader =
        ImageReader.newInstance(size.width, size.height, PixelFormat.RGBA_8888, 3).apply {
            setOnImageAvailableListener(::take, handler)
        }

    private fun take(from: ImageReader) {
        if (from !== reader) return
        val image = from.acquireLatestImage() ?: return
        newest?.close()
        newest = image
        if (!isWaiting) {
            isWaiting = true
            handler.postAtTime(show, maxOf(SystemClock.uptimeMillis(), shownAt + PICTURE_GAP_MS))
        }
    }

    override fun onDestroy() {
        if (projection != null) {
            isOpen = false
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                getSystemService(DisplayManager::class.java).unregisterDisplayListener(turns)
            }
            if (::handler.isInitialized) {
                handler.removeCallbacks(show)
                handler.post {
                    display?.release()
                    newest?.close()
                    newest = null
                    reader?.close()
                    reader = null
                    projection?.stop()
                }
            }
            if (thread.isAlive) thread.quitSafely()
            screenClosed()
        }
        super.onDestroy()
    }

    companion object {
        const val CONSENT = "consent"
        private const val NOTIFICATION = 7103
        private const val LONGEST_SIDE = 1280f
        private const val PICTURE_GAP_MS = 70L

        @Volatile
        var isOpen = false
            private set
    }
}
