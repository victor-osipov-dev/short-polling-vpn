package com.vpnproxy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Build
import androidx.core.app.NotificationCompat
import java.util.Locale

/**
 * Единое уведомление приложения для режимов Proxy и VPN.
 * Оба сервиса используют один канал и один id, поэтому в шторке
 * показывается только одна карточка с актуальным статусом и трафиком.
 */
object VpnNotify {
    const val CHANNEL_ID = "proxy_channel"
    const val NOTIFICATION_ID = 1

    private var cachedLargeIcon: Bitmap? = null

    fun text(context: Context, ru: String, en: String): String {
        val lang = context.getSharedPreferences("vpnproxy", Context.MODE_PRIVATE)
            .getString("language", "ru")
        return if (lang == "en") en else ru
    }

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = context.getSystemService(NotificationManager::class.java)
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.channel_name),
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = context.getString(R.string.channel_desc)
                }
                nm.createNotificationChannel(channel)
            } else {
                // Keep the user-visible name in sync with the app version.
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.channel_name),
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = context.getString(R.string.channel_desc)
                }
                nm.createNotificationChannel(channel)
            }
        }
    }

    private fun largeIcon(context: Context): Bitmap? {
        cachedLargeIcon?.let { return it }
        val bmp = try {
            BitmapFactory.decodeResource(context.resources, R.mipmap.ic_launcher)
        } catch (_: Exception) {
            null
        }
        cachedLargeIcon = bmp
        return bmp
    }

    fun build(
        context: Context,
        title: String,
        text: String,
        bigText: String? = null,
        showStopAction: Boolean = true,
    ): Notification {
        ensureChannel(context)
        val launchIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentIntent = PendingIntent.getActivity(
            context,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = NotificationCompat.Builder(context, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(bigText ?: text))
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(contentIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
        largeIcon(context)?.let { builder.setLargeIcon(it) }
        if (showStopAction) {
            val stopIntent = Intent(context, ProxyService::class.java).apply {
                action = ProxyService.ACTION_STOP
            }
            val stopIntentPending = PendingIntent.getService(
                context,
                1,
                stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            builder.addAction(
                android.R.drawable.ic_menu_close_clear_cancel,
                text(context, "Отключить", "Disconnect"),
                stopIntentPending,
            )
        }
        return builder.build()
    }

    fun update(
        context: Context,
        title: String,
        text: String,
        bigText: String? = null,
    ) {
        val nm = context.getSystemService(NotificationManager::class.java)
        nm.notify(NOTIFICATION_ID, build(context, title, text, bigText))
    }

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val units = arrayOf("KB", "MB", "GB", "TB")
        var value = bytes.toDouble() / 1024.0
        var index = 0
        while (value >= 1024.0 && index < units.lastIndex) {
            value /= 1024.0
            index++
        }
        return if (value >= 100.0) {
            String.format(Locale.US, "%.0f %s", value, units[index])
        } else {
            String.format(Locale.US, "%.1f %s", value, units[index])
        }
    }

    fun formatDuration(seconds: Long): String {
        val total = seconds.coerceAtLeast(0)
        val h = total / 3600
        val m = (total % 3600) / 60
        val s = total % 60
        return if (h > 0) {
            String.format(Locale.US, "%d:%02d:%02d", h, m, s)
        } else {
            String.format(Locale.US, "%02d:%02d", m, s)
        }
    }
}
