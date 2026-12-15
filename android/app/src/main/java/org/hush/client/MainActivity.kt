package org.hush.client

import android.Manifest
import android.app.AlertDialog
import android.app.NativeActivity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.provider.Settings

class MainActivity : NativeActivity() {
    private external fun nativePermissions(camera: Boolean, microphone: Boolean)

    override fun onCreate(savedInstanceState: Bundle?) {
        System.loadLibrary("hush_android")
        super.onCreate(savedInstanceState)
        reportPermissions()
        requestMediaPermissions()
    }

    override fun onResume() {
        super.onResume()
        reportPermissions()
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
