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
import javax.net.ssl.HttpsURLConnection

class MainActivity : NativeActivity() {
    private external fun nativePermissions(camera: Boolean, microphone: Boolean)
    private var captureCallback: ScreenCaptureCallback? = null
    private var recordingCallback: Any? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        System.loadLibrary("hush_android")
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
        if (hasFocus) {
            applyImmersive()
        }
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
                val callback = java.util.function.Consumer<Int> { state ->
                    if (state == 1) {
                        warn("Screen recording is blocked during a meeting.")
                    }
                }
                val method = manager.javaClass.getMethod(
                    "addScreenRecordingCallback",
                    java.util.concurrent.Executor::class.java,
                    java.util.function.Consumer::class.java
                )
                recordingCallback = callback
                method.invoke(manager, mainExecutor, callback)
            } catch (_: Throwable) {
            }
        }
    }

    override fun onDestroy() {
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
                        java.util.function.Consumer::class.java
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
        requestPermissions(
            arrayOf(Manifest.permission.CAMERA, Manifest.permission.RECORD_AUDIO),
            REQUEST_CODE
        )
    }

    fun clearClipboardIfMatches(values: String) {
        val manager = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = manager.primaryClip ?: return
        if (clip.itemCount == 0) {
            return
        }
        val text = clip.getItemAt(0).text?.toString() ?: return
        if (values.split('\n').contains(text)) {
            manager.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQUEST_CODE) {
            reportPermissions()
            if (!hasMediaPermissions()) {
                showBlockedDialog()
            }
        }
    }

    private fun isGranted(permission: String): Boolean {
        return checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
    }

    private fun reportPermissions() {
        nativePermissions(
            isGranted(Manifest.permission.CAMERA),
            isGranted(Manifest.permission.RECORD_AUDIO)
        )
    }

    private fun hasMediaPermissions(): Boolean {
        return isGranted(Manifest.permission.CAMERA) && isGranted(Manifest.permission.RECORD_AUDIO)
    }

    private fun showBlockedDialog() {
        if (isFinishing || isDestroyed) {
            return
        }
        AlertDialog.Builder(this)
            .setTitle("hush")
            .setMessage("Camera or microphone access is blocked. Open system settings to grant access.")
            .setPositiveButton("Open settings") { _, _ -> openAppSettings() }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun openAppSettings() {
        startActivity(
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:$packageName")
            )
        )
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
