package com.vpnproxy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.BitmapFactory
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform

fun interface PyCallback {
    fun call(msg: Any?)
}

class ProxyService : Service() {

    companion object {
        const val CHANNEL_ID = "proxy_channel"
        const val NOTIFICATION_ID = VpnNotify.NOTIFICATION_ID
        const val ACTION_START = "com.vpnproxy.START"
        const val ACTION_STOP = "com.vpnproxy.STOP"
        const val ACTION_STATE = "com.vpnproxy.STATE"
        const val ACTION_URL_STATUS = "com.vpnproxy.URL_STATUS"
        const val ACTION_RESET_URL_ERRORS = "com.vpnproxy.RESET_URL_ERRORS"

        // Разделяемое состояние: позволяет UI прочитать фактическое состояние
        // сервиса при запуске Activity (если сервис уже работает после рестарта процесса).
        @Volatile
        var isProxyRunning = false
    }

    private var pythonThread: Thread? = null
    private var statusThread: Thread? = null
    @Volatile
    private var pythonStarted = false
    private var lastStatsTx = 0L
    private var lastStatsRx = 0L
    private var lastStatsAt = 0L

    private fun log(msg: String) {
        val intent = Intent("com.vpnproxy.LOG").apply {
            putExtra("msg", msg)
            setPackage(packageName) // Гарантируем доставку внутри приложения
        }
        sendBroadcast(intent)
    }

    override fun onCreate() {
        super.onCreate()
        VpnNotify.ensureChannel(this)
    }

    private fun broadcastState(running: Boolean) {
        isProxyRunning = running
        sendBroadcast(Intent(ACTION_STATE).apply {
            action = ACTION_STATE
            putExtra("running", running)
            setPackage(packageName)
        })
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                log("Service received START action")
                startProxy()
            }
            ACTION_STOP -> {
                log("Service received STOP action")
                stopProxy()
            }
            ACTION_RESET_URL_ERRORS -> {
                log("Service received RESET_URL_ERRORS action")
                resetUrlErrors()
            }
        }
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun modeTitle(profile: VpnProfile?): String {
        val mode = if (profile?.mode == "vpn") "VPN" else VpnNotify.text(this, "Прокси", "Proxy")
        val name = profile?.name?.takeIf { it.isNotBlank() }
        return if (name != null) "$mode · $name" else mode
    }

    private fun startProxy() {
        if (pythonStarted) {
            log("Proxy already running")
            return
        }

        val profile = ConfigManager(this).getActiveProfile()
        val notification = VpnNotify.build(
            this,
            modeTitle(profile),
            VpnNotify.text(this, "Подключение…", "Connecting…"),
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        log("Initializing Python...")
        if (!Python.isStarted()) {
            try {
                Python.start(AndroidPlatform(this))
                log("Python initialized successfully")
            } catch (e: Exception) {
                log("Python initialization failed: ${e.message}")
                return
            }
        }

        val configPath = ConfigManager(this).let { mgr ->
            mgr.save(mgr.load())
            "${filesDir.absolutePath}/config.json"
        }

        pythonStarted = true
        pythonThread = Thread({
            try {
                log("Starting Python engine...")
                val py = Python.getInstance()
                val module = py.getModule("proxy_engine")
                module.callAttr("start", configPath, PyCallback { msg ->
                    log(msg.toString())
                })
                log("Python engine 'start' called")
            } catch (e: Exception) {
                log("Python Engine Error: ${e.message}")
            }
        }, "python-proxy").also { it.start() }

        updateStatusNotification()
        broadcastState(true)
        startStatusPoller()

        if (ConfigManager(this).getActiveProfile()?.mode == "vpn") {
            log("Mode is VPN, starting TunService")
            // tun2socks стартует сразу с маршрутом на SOCKS. Если Python ещё
            // не поднял listener, первые соединения получают "connection
            // refused" — ждём порт, но не дольше 15 секунд.
            val port = ConfigManager(this).getActiveProfile()?.config?.socksBindPort ?: 8888
            Thread({
                if (waitForSocks(port, 15_000)) {
                    log("SOCKS5 is ready on 127.0.0.1:$port")
                } else {
                    log("SOCKS5 did not start in 15s; starting tun2socks anyway")
                }
                if (pythonStarted) startTunService()
            }, "tun-wait").start()
        }
    }

    private fun waitForSocks(port: Int, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            try {
                java.net.Socket().use { socket ->
                    socket.connect(java.net.InetSocketAddress("127.0.0.1", port), 300)
                }
                return true
            } catch (_: Exception) {
                try {
                    Thread.sleep(100)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }
        return false
    }

    private fun startTunService() {
        val intent = Intent(this, TunService::class.java).apply {
            action = TunService.ACTION_START
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun stopTunService() {
        try {
            val intent = Intent(this, TunService::class.java).apply {
                action = TunService.ACTION_STOP
            }
            startService(intent)
        } catch (_: Exception) {
        }
    }

    private fun stopProxy() {
        stopTunService()
        pythonStarted = false
        statusThread?.interrupt()
        statusThread = null
        if (Python.isStarted()) {
            try {
                val py = Python.getInstance()
                val module = py.getModule("proxy_engine")
                module.callAttr("stop")
            } catch (_: Exception) {}
        }
        pythonThread?.interrupt()
        pythonThread = null
        broadcastState(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopProxy()
        super.onDestroy()
    }

    /** Периодически отправляет UI снимок состояния URL (карантин/ошибки). */
    private fun startStatusPoller() {
        if (statusThread?.isAlive == true) return
        statusThread = Thread({
            while (pythonStarted) {
                broadcastUrlStatus()
                updateStatusNotification()
                try {
                    Thread.sleep(1500)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }, "url-status").also { it.start() }
    }

    private fun broadcastUrlStatus() {
        if (!pythonStarted || !Python.isStarted()) return
        try {
            val json = Python.getInstance()
                .getModule("proxy_engine")
                .callAttr("get_url_status")
                ?.toString() ?: "[]"
            sendBroadcast(Intent(ACTION_URL_STATUS).apply {
                putExtra("status", json)
                setPackage(packageName)
            })
        } catch (_: Exception) {
        }
    }

    private fun resetUrlErrors() {
        if (!pythonStarted || !Python.isStarted()) return
        try {
            Python.getInstance()
                .getModule("proxy_engine")
                .callAttr("reset_url_status")
            broadcastUrlStatus()
        } catch (_: Exception) {
        }
    }

    private fun fetchEngineStats(): org.json.JSONObject? {
        if (!pythonStarted || !Python.isStarted()) return null
        return try {
            val raw = Python.getInstance()
                .getModule("proxy_engine")
                .callAttr("get_stats")
                ?.toString() ?: return null
            if (raw.isBlank()) return null
            org.json.JSONObject(raw)
        } catch (_: Exception) {
            null
        }
    }

    private fun updateStatusNotification() {
        val profile = ConfigManager(this).getActiveProfile()
        val title = modeTitle(profile)
        val stats = fetchEngineStats()
        if (stats == null || !stats.has("tx")) {
            VpnNotify.update(
                this,
                title,
                VpnNotify.text(this, "Подключение…", "Connecting…"),
            )
            return
        }
        val tx = stats.optLong("tx", 0L)
        val rx = stats.optLong("rx", 0L)
        val sessions = stats.optInt("sessions", 0)
        val uptime = stats.optLong("uptime", 0L)
        val now = System.currentTimeMillis()
        val dt = if (lastStatsAt > 0L) (now - lastStatsAt) / 1000.0 else 0.0
        val txSpeed = if (dt > 0.2) ((tx - lastStatsTx).coerceAtLeast(0L) / dt).toLong() else 0L
        val rxSpeed = if (dt > 0.2) ((rx - lastStatsRx).coerceAtLeast(0L) / dt).toLong() else 0L
        lastStatsTx = tx
        lastStatsRx = rx
        lastStatsAt = now
        val total = "↑ ${VpnNotify.formatBytes(tx)}  ↓ ${VpnNotify.formatBytes(rx)}"
        val text = "$total  ·  ${VpnNotify.formatDuration(uptime)}"
        val big = buildString {
            append(VpnNotify.text(this@ProxyService, "Профиль", "Profile"))
                .append(": ").append(profile?.name ?: "—").append('\n')
            append(VpnNotify.text(this@ProxyService, "Трафик", "Traffic"))
                .append(": ↑ ").append(VpnNotify.formatBytes(tx))
                .append("  ↓ ").append(VpnNotify.formatBytes(rx)).append('\n')
            append(VpnNotify.text(this@ProxyService, "Скорость", "Speed"))
                .append(": ↑ ").append(VpnNotify.formatBytes(txSpeed)).append("/s")
                .append("  ↓ ").append(VpnNotify.formatBytes(rxSpeed)).append("/s").append('\n')
            append(VpnNotify.text(this@ProxyService, "Сессий", "Sessions"))
                .append(": ").append(sessions).append("  ·  ")
                .append(VpnNotify.text(this@ProxyService, "Время", "Uptime"))
                .append(": ").append(VpnNotify.formatDuration(uptime))
        }
        VpnNotify.update(this, title, text, big)
    }
}
