package org.hush.client

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder

class CallService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!goToForeground(NOTIFICATION, "You are in a call", soundAndCamera())) stopSelf()
        return START_NOT_STICKY
    }

    companion object {
        private const val NOTIFICATION = 7104
    }
}

internal fun Context.soundAndCamera(): Int {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return 0
    val kinds = mapOf(
        Manifest.permission.RECORD_AUDIO to ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE,
        Manifest.permission.CAMERA to ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA
    )
    return kinds
        .filterKeys { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }
        .values
        .fold(0, Int::or)
}

internal fun Service.goToForeground(id: Int, title: String, kinds: Int): Boolean {
    val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("call", "Calls", NotificationManager.IMPORTANCE_LOW)
        )
        Notification.Builder(this, "call")
    } else {
        @Suppress("DEPRECATION")
        Notification.Builder(this)
    }
    val back = PendingIntent.getActivity(
        this,
        0,
        Intent(this, MainActivity::class.java),
        PendingIntent.FLAG_IMMUTABLE
    )
    val notification = builder
        .setSmallIcon(R.drawable.ic_launcher_foreground)
        .setContentTitle(title)
        .setContentText("Tap to go back to hush")
        .setContentIntent(back)
        .setOngoing(true)
        .build()
    return try {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || kinds == 0) {
            startForeground(id, notification)
        } else {
            startForeground(id, notification, kinds)
        }
        true
    } catch (_: SecurityException) {
        false
    }
}
