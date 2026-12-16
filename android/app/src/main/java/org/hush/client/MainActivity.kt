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

    private fun registerCaptureWarning() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val callback = object : ScreenCaptureCallback {
                override fun onScreenCaptured() {
                    if (isFinishing || isDestroyed) {
                        return
                    }
                    Toast.makeText(
                        this@MainActivity,
                        "Screenshots are blocked during a meeting.",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
            captureCallback = callback
            registerScreenCaptureCallback(mainExecutor, callback)
        }
        if (Build.VERSION.SDK_INT >= 35) {
            try {
                val manager = getSystemService(Context.WINDOW_SERVICE)
                val callback = java.util.function.Consumer<Int> { state ->
                    if (state == 1 && !isFinishing && !isDestroyed) {
                        Toast.makeText(
                            this@MainActivity,
                            "Screen recording is blocked during a meeting.",
                            Toast.LENGTH_SHORT
                        ).show()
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
                // Screen-recording detection needs Android 15 or newer.
            }
        }
    }

    override fun onDestroy() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            captureCallback?.let { unregisterScreenCaptureCallback(it) }
        }
        captureCallback = null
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

    private fun reportPermissions() {
        nativePermissions(
            checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED,
            checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        )
    }

    private fun hasMediaPermissions(): Boolean {
        return checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED &&
            checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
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

    external fun installApk(path: String)

    companion object {
        private const val REQUEST_CODE = 7101
    }
}
