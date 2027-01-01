package org.hush.client

import android.Manifest
import android.app.Activity
import android.app.Activity.ScreenCaptureCallback
import android.app.AlertDialog
import android.app.NativeActivity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.content.res.Configuration
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.provider.Settings
import android.util.DisplayMetrics
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.WindowManager
import android.widget.Toast
import java.io.File
import java.net.URL
import java.util.concurrent.Executor
import java.util.function.Consumer
import javax.net.ssl.HttpsURLConnection

object ScreenShareNative {
    external fun nativeScreenMetrics(width: Int, height: Int)
    external fun nativeScreenFrame(rgba: ByteArray, width: Int, height: Int)
    external fun nativeScreenShareStopped()
}

internal fun displayMetrics(context: Context): Triple<Int, Int, Int> {
    val wm = context.getSystemService(Context.WINDOW_SERVICE) as WindowManager
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        val b = wm.maximumWindowMetrics.bounds
        return Triple(b.width(), b.height(), context.resources.displayMetrics.densityDpi)
    }
    val dm = DisplayMetrics()
    @Suppress("DEPRECATION")
    wm.defaultDisplay.getRealMetrics(dm)
    return Triple(dm.widthPixels, dm.heightPixels, dm.densityDpi)
}

class ScreenShareService : Service() {
    private var projection: MediaProjection? = null
    private var display: VirtualDisplay? = null
    private var reader: ImageReader? = null
    private var thread: HandlerThread? = null
    private var handler: Handler? = null
    private var frameBuf = ByteArray(0)
    private var maxLong = 1280
    private var capW = 0
    private var capH = 0
    private var density = 320
    private var notifiedStop = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val resultCode = intent?.getIntExtra(EXTRA_CODE, Activity.RESULT_CANCELED) ?: Activity.RESULT_CANCELED
        val data: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent?.getParcelableExtra(EXTRA_DATA, Intent::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent?.getParcelableExtra(EXTRA_DATA)
        }
        if (resultCode != Activity.RESULT_OK || data == null) {
            notifyStopped()
            stopSelf()
            return START_NOT_STICKY
        }
        maxLong = intent?.getIntExtra(EXTRA_MAX_LONG, 1280) ?: 1280
        startAsForeground()
        val mgr = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        val mp = runCatching { mgr.getMediaProjection(resultCode, data) }.getOrNull() ?: run {
            notifyStopped()
            stopSelf()
            return START_NOT_STICKY
        }
        releaseCapture()
        active = true
        notifiedStop = false
        val bg = HandlerThread("hush-screen").apply { start() }
        val h = Handler(bg.looper)
        thread = bg
        handler = h
        projection = mp
        mp.registerCallback(object : MediaProjection.Callback() {
            override fun onStop() {
                notifyStopped()
                stopSelf()
            }
        }, h)
        startCapture(mp, h)
        return START_NOT_STICKY
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        val mp = projection ?: return
        val h = handler ?: return
        val (dw, dh, dpi) = displayMetrics(this)
        if ((dw > dh) != (capW > capH)) {
            density = dpi
            val (nw, nh) = scaledSize(dw, dh)
            capW = nw
            capH = nh
            val prevReader = reader
            val nextReader = buildReader(nw, nh, h)
            reader = nextReader
            display?.resize(nw, nh, dpi)
            display?.setSurface(nextReader.surface)
            prevReader?.close()
            ScreenShareNative.nativeScreenMetrics(dw, dh)
        }
    }

    private fun startAsForeground() {
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(CHANNEL_ID, "Screen sharing", NotificationManager.IMPORTANCE_LOW)
            nm.createNotificationChannel(channel)
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notif = builder
            .setContentTitle("hush")
            .setContentText("Sharing your screen")
            .setSmallIcon(android.R.drawable.presence_video_online)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun scaledSize(w: Int, h: Int): Pair<Int, Int> {
        val longSide = maxOf(w, h).coerceAtLeast(2)
        val scale = (maxLong.toFloat() / longSide).coerceAtMost(1f)
        return ((w * scale).toInt() and 1.inv()).coerceAtLeast(2) to
            ((h * scale).toInt() and 1.inv()).coerceAtLeast(2)
    }

    private fun startCapture(mp: MediaProjection, h: Handler) {
        val (dw, dh, dpi) = displayMetrics(this)
        density = dpi
        val (cw, ch) = scaledSize(dw, dh)
        capW = cw
        capH = ch
        val ir = buildReader(cw, ch, h)
        reader = ir
        display = mp.createVirtualDisplay(
            "hush-screen",
            cw,
            ch,
            dpi,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
            ir.surface,
            null,
            h
        )
    }

    private fun buildReader(w: Int, h: Int, handler: Handler): ImageReader {
        val ir = ImageReader.newInstance(w, h, PixelFormat.RGBA_8888, 2)
        ir.setOnImageAvailableListener({ r ->
            val img = r.acquireLatestImage() ?: return@setOnImageAvailableListener
            try {
                val plane = img.planes[0]
                val iw = img.width
                val ih = img.height
                val rowStride = plane.rowStride
                val pxStride = plane.pixelStride
                val buf = plane.buffer
                val rowBytes = iw * 4
                val need = ih * rowBytes
                if (frameBuf.size != need) frameBuf = ByteArray(need)
                if (pxStride == 4 && rowStride == rowBytes) {
                    buf.get(frameBuf, 0, need)
                } else {
                    for (y in 0 until ih) {
                        buf.position(y * rowStride)
                        if (pxStride == 4) {
                            buf.get(frameBuf, y * rowBytes, rowBytes)
                        } else {
                            for (x in 0 until iw) {
                                val src = y * rowStride + x * pxStride
                                val dst = y * rowBytes + x * 4
                                frameBuf[dst] = buf.get(src)
                                frameBuf[dst + 1] = buf.get(src + 1)
                                frameBuf[dst + 2] = buf.get(src + 2)
                                frameBuf[dst + 3] = buf.get(src + 3)
                            }
                        }
                    }
                }
                ScreenShareNative.nativeScreenFrame(frameBuf, iw, ih)
            } finally {
                img.close()
            }
        }, handler)
        return ir
    }

    private fun notifyStopped() {
        if (!notifiedStop) {
            notifiedStop = true
            ScreenShareNative.nativeScreenShareStopped()
        }
    }

    private fun releaseCapture() {
        active = false
        display?.release()
        display = null
        reader?.close()
        reader = null
        projection?.stop()
        projection = null
        thread?.quitSafely()
        thread = null
        handler = null
    }

    override fun onDestroy() {
        releaseCapture()
        notifyStopped()
        super.onDestroy()
    }

    companion object {
        @Volatile
        internal var active = false
        private const val CHANNEL_ID = "hush_screen"
        private const val NOTIF_ID = 7102
        private const val EXTRA_CODE = "code"
        private const val EXTRA_DATA = "data"
        private const val EXTRA_MAX_LONG = "max_long"

        fun start(context: Context, code: Int, data: Intent, maxLong: Int) {
            active = true
            val intent = Intent(context, ScreenShareService::class.java)
                .putExtra(EXTRA_CODE, code)
                .putExtra(EXTRA_DATA, data)
                .putExtra(EXTRA_MAX_LONG, maxLong)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            if (!active) return
            active = false
            context.stopService(Intent(context, ScreenShareService::class.java))
        }
    }
}

class MainActivity : NativeActivity() {
    private external fun nativePermissions(camera: Boolean, microphone: Boolean)
    private var captureCallback: ScreenCaptureCallback? = null
    private var recordingCallback: Any? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private var inCall = false
    private var requestedMaxLong = 1280
    private var shareCancelled = false

    override fun onCreate(savedInstanceState: Bundle?) {
        System.loadLibrary("hush_android")
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
        applyImmersive()
        registerCaptureWarning()
        reportScreenMetrics()
        reportPermissions()
        requestMediaPermissions()
    }

    override fun onResume() {
        super.onResume()
        applyImmersive()
        reportScreenMetrics()
        reportPermissions()
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        reportScreenMetrics()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) applyImmersive()
    }

    private fun reportScreenMetrics() {
        val (w, h, _) = displayMetrics(this)
        ScreenShareNative.nativeScreenMetrics(w, h)
    }

    fun startScreenShare(maxWidth: Int, maxHeight: Int) {
        shareCancelled = false
        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        requestedMaxLong = maxOf(maxWidth, maxHeight).coerceAtLeast(320)
        ScreenShareService.stop(this)
        val mgr = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        @Suppress("DEPRECATION")
        startActivityForResult(mgr.createScreenCaptureIntent(), SCREEN_SHARE_REQUEST_CODE)
    }

    fun stopScreenShare() {
        shareCancelled = true
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        ScreenShareService.stop(this)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != SCREEN_SHARE_REQUEST_CODE) return
        if (shareCancelled || resultCode != Activity.RESULT_OK || data == null) {
            shareCancelled = false
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            ScreenShareNative.nativeScreenShareStopped()
            return
        }
        ScreenShareService.start(this, resultCode, data, requestedMaxLong)
    }

    private fun warn(message: String) {
        if (!isFinishing && !isDestroyed) {
            Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
        }
    }

    private fun registerCaptureWarning() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val callback = object : ScreenCaptureCallback {
                override fun onScreenCaptured() {
                    if (inCall) warn("Screenshots are blocked during a meeting.")
                }
            }
            captureCallback = callback
            registerScreenCaptureCallback(mainExecutor, callback)
        }
        if (Build.VERSION.SDK_INT >= 35) {
            try {
                val manager = getSystemService(Context.WINDOW_SERVICE)
                val callback = Consumer<Int> { state ->
                    if (state == 1 && inCall && !ScreenShareService.active) {
                        warn("Screen recording is blocked during a meeting.")
                    }
                }
                val method = manager.javaClass.getMethod(
                    "addScreenRecordingCallback",
                    Executor::class.java,
                    Consumer::class.java
                )
                recordingCallback = callback
                method.invoke(manager, mainExecutor, callback)
            } catch (_: Throwable) {
            }
        }
    }

    override fun onDestroy() {
        ScreenShareService.stop(this)
        releaseNetworkLocks()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            captureCallback?.let { unregisterScreenCaptureCallback(it) }
        }
        captureCallback = null
        if (Build.VERSION.SDK_INT >= 35) {
            recordingCallback?.let { callback ->
                runCatching {
                    val manager = getSystemService(Context.WINDOW_SERVICE)
                    manager.javaClass.getMethod(
                        "removeScreenRecordingCallback",
                        Consumer::class.java
                    ).invoke(manager, callback)
                }
            }
        }
        recordingCallback = null
        super.onDestroy()
    }

    private fun applyImmersive() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val attributes = window.attributes
            attributes.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
            window.attributes = attributes
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setDecorFitsSystemWindows(false)
            window.insetsController?.let { controller ->
                controller.hide(WindowInsets.Type.systemBars())
                controller.systemBarsBehavior = WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
            }
        } else {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = (
                View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY or
                    View.SYSTEM_UI_FLAG_FULLSCREEN or
                    View.SYSTEM_UI_FLAG_HIDE_NAVIGATION or
                    View.SYSTEM_UI_FLAG_LAYOUT_STABLE or
                    View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or
                    View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                )
        }
    }

    fun requestMediaPermissions() {
        requestPermissions(arrayOf(Manifest.permission.CAMERA, Manifest.permission.RECORD_AUDIO), REQUEST_CODE)
    }

    fun setInCall(inCall: Boolean) {
        this.inCall = inCall
        applyImmersive()
        if (inCall) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            holdNetworkLocks()
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            releaseNetworkLocks()
        }
    }

    private fun holdNetworkLocks() {
        if (wifiLock != null) return
        val wifi = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
        @Suppress("DEPRECATION")
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            WifiManager.WIFI_MODE_FULL_LOW_LATENCY
        } else {
            WifiManager.WIFI_MODE_FULL_HIGH_PERF
        }
        wifiLock = wifi.createWifiLock(mode, "hush:call").apply {
            setReferenceCounted(false)
            acquire()
        }
        multicastLock = wifi.createMulticastLock("hush:call").apply {
            setReferenceCounted(false)
            acquire()
        }
    }

    private fun releaseNetworkLocks() {
        wifiLock?.release()
        wifiLock = null
        multicastLock?.release()
        multicastLock = null
    }

    fun clearClipboardIfMatches(values: String) {
        val manager = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = manager.primaryClip ?: return
        val text = clip.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString() ?: return
        if (text in values.splitToSequence('\n')) {
            manager.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQUEST_CODE) return
        reportPermissions()
        if (!hasMediaPermissions()) showBlockedDialog()
    }

    private fun isGranted(permission: String): Boolean =
        checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED

    private fun reportPermissions() {
        nativePermissions(
            isGranted(Manifest.permission.CAMERA),
            isGranted(Manifest.permission.RECORD_AUDIO)
        )
    }

    private fun hasMediaPermissions(): Boolean =
        isGranted(Manifest.permission.CAMERA) && isGranted(Manifest.permission.RECORD_AUDIO)

    private fun showBlockedDialog() {
        if (isFinishing || isDestroyed) return
        AlertDialog.Builder(this)
            .setTitle("hush")
            .setMessage("Camera or microphone access is blocked. Open system settings to grant access.")
            .setPositiveButton("Open settings") { _, _ -> openAppSettings() }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun openAppSettings() {
        startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
    }

    fun fetchUpdate(url: String): String? {
        var connection: HttpsURLConnection? = null
        return try {
            val secure = URL(url).openConnection() as HttpsURLConnection
            connection = secure
            secure.connectTimeout = FETCH_TIMEOUT_MS
            secure.readTimeout = FETCH_TIMEOUT_MS
            secure.setRequestProperty("User-Agent", USER_AGENT)
            if (secure.responseCode != 200) {
                null
            } else {
                secure.inputStream.bufferedReader().use { it.readText() }
            }
        } catch (_: Exception) {
            null
        } finally {
            connection?.disconnect()
        }
    }

    fun downloadUpdate(url: String, path: String): Boolean {
        var connection: HttpsURLConnection? = null
        return try {
            val target = File(path)
            val updateDir = File(cacheDir, "updates").canonicalFile
            if (!target.canonicalFile.path.startsWith(updateDir.path + File.separator)) return false
            target.parentFile?.mkdirs()
            val secure = URL(url).openConnection() as HttpsURLConnection
            connection = secure
            secure.connectTimeout = DOWNLOAD_TIMEOUT_MS
            secure.readTimeout = DOWNLOAD_TIMEOUT_MS
            secure.setRequestProperty("User-Agent", USER_AGENT)
            if (secure.responseCode != 200) {
                false
            } else {
                secure.inputStream.use { input ->
                    target.outputStream().use { output -> input.copyTo(output) }
                }
                true
            }
        } catch (_: Exception) {
            false
        } finally {
            connection?.disconnect()
        }
    }

    external fun installApk(path: String): Boolean

    companion object {
        private const val REQUEST_CODE = 7101
        private const val SCREEN_SHARE_REQUEST_CODE = 7102
        private const val USER_AGENT = "hush/1.0.0"
        private const val FETCH_TIMEOUT_MS = 25_000
        private const val DOWNLOAD_TIMEOUT_MS = 1_800_000
    }
}
