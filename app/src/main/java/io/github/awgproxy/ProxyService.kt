package io.github.awgproxy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import java.util.concurrent.Executors

class ProxyService : Service() {
    private val executor = Executors.newSingleThreadExecutor()

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                executor.execute {
                    NativeBridge.stopNative()
                    publishState("Остановлено")
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                }
            }
            ACTION_START -> {
                createNotificationChannel()
                startForeground(NOTIFICATION_ID, notification("Запуск локального прокси"))
                executor.execute {
                    try {
                        val config = ConfigStore.load(this)
                            ?: error("Сначала импортируйте WireGuard/AWG конфигурацию")
                        val error = NativeBridge.startNative(config)
                        check(error.isEmpty()) { error }
                        publishState("Прокси запущен")
                        getSystemService(NotificationManager::class.java)
                            .notify(NOTIFICATION_ID, notification("SOCKS5 127.0.0.1:1080"))
                    } catch (failure: Exception) {
                        publishState("Ошибка запуска: ${failure.message ?: "неизвестная ошибка"}")
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf(startId)
                    }
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        executor.execute { NativeBridge.stopNative() }
        executor.shutdown()
        super.onDestroy()
    }

    private fun publishState(message: String) {
        sendBroadcast(
            Intent(ACTION_STATUS)
                .setPackage(packageName)
                .putExtra(EXTRA_STATUS, message)
        )
    }

    private fun notification(message: String): Notification {
        val intent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle("AWG Proxy")
            .setContentText(message)
            .setContentIntent(intent)
            .setOngoing(true)
            .build()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "Локальный прокси",
                    NotificationManager.IMPORTANCE_LOW
                )
            )
        }
    }

    companion object {
        const val ACTION_START = "io.github.awgproxy.START"
        const val ACTION_STOP = "io.github.awgproxy.STOP"
        const val ACTION_STATUS = "io.github.awgproxy.STATUS"
        const val EXTRA_STATUS = "status"
        private const val CHANNEL_ID = "awgproxy"
        private const val NOTIFICATION_ID = 41
    }
}
