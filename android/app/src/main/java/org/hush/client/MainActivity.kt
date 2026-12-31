package org.hush.client

import android.Manifest
import android.app.Activity.ScreenCaptureCallback
import android.app.AlertDialog
import android.app.NativeActivity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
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

class MainActivity : NativeActivity() {
    private external fun nativePermissions(camera: Boolean, microphone: Boolean)
    private var captureCallback: ScreenCaptureCallback? = null
    private var recordingCallback: Any? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var multicastLock: WifiManager.MulticastLock? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        System.loadLibrary("hush_android")
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
        applyImmersive()
        registerCaptureWarning()
        reportPermissions()
        requestMediaPermissions()
    }

    override fun onResume() {
        super.onResume()
        applyImmersive()
        reportPermissions()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) applyImmersive()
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
                    warn("Screenshots are blocked during a meeting.")
                }
            }
            captureCallback = callback
            registerScreenCaptureCallback(mainExecutor, callback)
        }
        if (Build.VERSION.SDK_INT >= 35) {
            try {
                val manager = getSystemService(Context.WINDOW_SERVICE)
                val callback = Consumer<Int> { state ->
                    if (state == 1) {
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
        private const val USER_AGENT = "hush/1.0.0"
        private const val FETCH_TIMEOUT_MS = 25_000
        private const val DOWNLOAD_TIMEOUT_MS = 1_800_000
    }
}
