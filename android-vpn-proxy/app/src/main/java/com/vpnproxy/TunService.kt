package com.vpnproxy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.net.InetAddress

class TunService : VpnService() {

    companion object {
        const val CHANNEL_ID = VpnNotify.CHANNEL_ID
        const val NOTIFICATION_ID = VpnNotify.NOTIFICATION_ID
        const val ACTION_START = "com.vpnproxy.TUN_START"
        const val ACTION_STOP = "com.vpnproxy.TUN_STOP"
        const val VPN_ADDR = "10.8.0.2"
        // Публичный IP в качестве DNS внутри TUN: Android Private DNS
        // (opportunistic DoT) тогда проверяет 1.1.1.1:853, а не виртуальный
        // шлюз 10.0.0.x/10.8.0.1, который мы не обслуживаем по TCP. Сами
        // запросы всё равно попадают в TUN и уходят на сервер (FLAG_DNS).
        const val VPN_DNS = "1.1.1.1"
        const val VPN_MTU = 1500
    }

    private data class Ipv4Prefix(val network: Long, val length: Int)

    private fun formatIpv4(value: Long): String =
        "${(value ushr 24) and 0xFF}.${(value ushr 16) and 0xFF}.${(value ushr 8) and 0xFF}.${value and 0xFF}"

    private fun ipv4ToLong(text: String): Long? {
        val parts = text.trim().split('.')
        if (parts.size != 4) return null
        var value = 0L
        for (part in parts) {
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255) return null
            value = (value shl 8) or octet.toLong()
        }
        return value
    }

    private fun parseIpv4Prefix(text: String): Ipv4Prefix? {
        val pieces = text.trim().split('/')
        if (pieces.size > 2) return null
        val ip = ipv4ToLong(pieces[0]) ?: return null
        val length = if (pieces.size == 2) pieces[1].toIntOrNull() ?: return null else 32
        if (length !in 0..32) return null
        val mask = if (length == 0) 0L else (0xFFFFFFFFL shl (32 - length)) and 0xFFFFFFFFL
        return Ipv4Prefix(ip and mask, length)
    }

    /**
     * Supports IPv4 addresses, IPv4 CIDR networks and hostnames (resolved to
     * IPv4 /32 routes). Hostname resolution runs on a worker thread with a
     * short timeout so it is safe on the service main thread.
     */
    private fun resolveExcludedIpv4(entries: List<String>): List<Ipv4Prefix> {
        val result = linkedSetOf<Ipv4Prefix>()
        for (raw in entries) {
            val value = raw.trim()
            if (value.isEmpty()) continue
            val parsed = parseIpv4Prefix(value)
            if (parsed != null) {
                result.add(parsed)
                continue
            }
            val resolved = java.util.concurrent.CopyOnWriteArrayList<Ipv4Prefix>()
            val worker = Thread({
                try {
                    for (address in InetAddress.getAllByName(value)) {
                        val bytes = address.address
                        if (bytes.size == 4) {
                            var ip = 0L
                            for (b in bytes) ip = (ip shl 8) or (b.toLong() and 0xFF)
                            resolved.add(Ipv4Prefix(ip, 32))
                        }
                    }
                } catch (e: Exception) {
                    log("exclude: cannot resolve $value: ${e.message}")
                }
            }, "vpn-exclude-dns")
            worker.isDaemon = true
            worker.start()
            worker.join(2500)
            if (worker.isAlive) {
                log("exclude: resolve timeout for $value")
            } else {
                result.addAll(resolved)
            }
        }
        return result.toList()
    }

    private fun appendRangeAsCidrs(out: MutableList<Pair<String, Int>>, from: Long, to: Long) {
        var start = from
        while (start <= to) {
            var hostBits = if (start == 0L) 32 else Integer.numberOfTrailingZeros(start.toInt())
            while (hostBits > 0 && start + (1L shl hostBits) - 1L > to) hostBits--
            out.add(formatIpv4(start) to (32 - hostBits))
            start += (1L shl hostBits)
        }
    }

    /** IPv4 CIDRs covering 0.0.0.0/0 minus the excluded prefixes (for API < 33). */
    private fun complementIpv4Routes(excluded: List<Ipv4Prefix>): List<Pair<String, Int>> {
        val maxIp = 0xFFFFFFFFL
        val ranges = excluded.map { p ->
            val hostBits = 32 - p.length
            val end = p.network or if (hostBits == 32) maxIp else ((1L shl hostBits) - 1L)
            p.network to end
        }.sortedBy { it.first }
        val merged = mutableListOf<Pair<Long, Long>>()
        for (range in ranges) {
            if (merged.isEmpty() || range.first > merged.last().second + 1L) {
                merged.add(range)
            } else {
                val last = merged.last()
                merged[merged.lastIndex] = last.first to maxOf(last.second, range.second)
            }
        }
        val out = mutableListOf<Pair<String, Int>>()
        var cursor = 0L
        for ((start, end) in merged) {
            if (start > cursor) appendRangeAsCidrs(out, cursor, start - 1L)
            if (end >= cursor) cursor = end + 1L
        }
        if (cursor <= maxIp) appendRangeAsCidrs(out, cursor, maxIp)
        return out
    }

    private fun applyIpv4Routes(builder: VpnService.Builder, exclusions: List<Ipv4Prefix>) {
        if (exclusions.isEmpty()) {
            builder.addRoute("0.0.0.0", 0)
            return
        }
        val description = exclusions.joinToString(", ") { "${formatIpv4(it.network)}/${it.length}" }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            builder.addRoute("0.0.0.0", 0)
            for (prefix in exclusions) {
                try {
                    val address = InetAddress.getByAddress(byteArrayOf(
                        ((prefix.network ushr 24) and 0xFF).toByte(),
                        ((prefix.network ushr 16) and 0xFF).toByte(),
                        ((prefix.network ushr 8) and 0xFF).toByte(),
                        (prefix.network and 0xFF).toByte(),
                    ))
                    builder.excludeRoute(IpPrefix(address, prefix.length))
                } catch (e: Exception) {
                    log("excludeRoute failed for $description: ${e.message}")
                }
            }
            log("VPN route exclusions (excludeRoute): $description")
        } else {
            val routes = complementIpv4Routes(exclusions)
            for ((address, length) in routes) builder.addRoute(address, length)
            log("VPN route exclusions (complement, ${routes.size} routes): $description")
        }
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var handler: Handler? = null
    @Volatile
    private var tailRunning = false

    override fun onCreate() {
        super.onCreate()
        VpnNotify.ensureChannel(this)
        handler = Handler(Looper.getMainLooper())
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> startVpn()
            ACTION_STOP -> stopVpn()
        }
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?) = super.onBind(intent)

    private fun log(msg: String) {
        val intent = Intent("com.vpnproxy.LOG").apply {
            putExtra("msg", "[vpn] $msg")
            setPackage(packageName)
        }
        sendBroadcast(intent)
    }

    private fun startVpn() {
        if (vpnInterface != null) return
        val profile = ConfigManager(this).getActiveProfile()
        if (profile == null || profile.mode != "vpn") {
            log("Active profile is not in VPN mode")
            stopSelf()
            return
        }

        val notification = VpnNotify.build(
            this,
            "VPN · ${profile.name}",
            VpnNotify.text(this, "Запуск VPN…", "Starting VPN…"),
        )
        startForeground(NOTIFICATION_ID, notification)

        val excludedIpv4 = resolveExcludedIpv4(profile.config.vpnExclude)
        val builder = Builder().apply {
            setSession(getString(R.string.app_name))
            setMtu(VPN_MTU)
            addAddress(VPN_ADDR, 24)
            // Без этого Android шлёт DNS в обход VPN (в DNS Wi-Fi/мобильной
            // сети), и заблокированные провайдером домены не резолвятся.
            // Запросы на VPN_DNS попадают в TUN, tun2socks передаёт их через
            // SOCKS5 UDP ASSOCIATE, а proxy_engine шлёт FLAG_DNS на сервер —
            // резолвинг идёт с exit-узла, как в десктопном клиенте.
            addDnsServer(VPN_DNS)
            applyIpv4Routes(this, excludedIpv4)
            try {
                addRoute("::", 0)
            } catch (_: Exception) {
            }
            when (profile.routing.mode) {
                "allow" -> profile.routing.allowedApps.forEach { rule ->
                    try {
                        addAllowedApplication(rule.packageName)
                    } catch (_: Exception) {
                    }
                }
                "block" -> {
                    profile.routing.blockedApps.forEach { rule ->
                        try {
                            addDisallowedApplication(rule.packageName)
                        } catch (_: Exception) {
                        }
                    }
                    try {
                        addDisallowedApplication(packageName)
                    } catch (_: Exception) {
                    }
                }
                else -> try {
                    addDisallowedApplication(packageName)
                } catch (_: Exception) {
                }
            }
        }

        val pfd = builder.establish()
        if (pfd == null) {
            log("Establish failed (permission revoked?)")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        vpnInterface = pfd

        val bin = extractBinary()
        log("ABIs: " + Build.SUPPORTED_ABIS.joinToString())
        if (bin == null) {
            log("No tun2socks binary for ABI " + Build.SUPPORTED_ABIS.firstOrNull())
            pfd.close()
            vpnInterface = null
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        val fd = pfd.fd
        val logLevel = when (profile.config.loggingLevel.uppercase()) {
            "DEBUG" -> "debug"
            "WARN" -> "warn"
            "ERROR" -> "error"
            else -> "info"
        }
        val argv = arrayOf(
            bin.absolutePath,
            "-d", "fd://$fd",
            "-p", "socks5://127.0.0.1:${profile.config.socksBindPort}",
            "--mtu", VPN_MTU.toString(),
            "--loglevel", logLevel
        )
        val logFile = File(filesDir, "tun2socks.log")

        log("launching tun2socks: ${bin.absolutePath} fd=$fd socks=127.0.0.1:${profile.config.socksBindPort}")
        TunRunner.launch(fd, argv, logFile.absolutePath) { code ->
            log("tun2socks exited: $code")
            val tail = try {
                if (logFile.exists()) logFile.readLines().takeLast(40).joinToString("\n") else ""
            } catch (_: Exception) {
                ""
            }
            if (tail.isNotBlank()) log("tun2socks.log tail:\n$tail")
            handler?.post {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
        log("VPN established on $VPN_ADDR (dns $VPN_DNS), socks→127.0.0.1:${profile.config.socksBindPort}")
        tailRunning = true
        startLogTailer(logFile)
        VpnNotify.update(
            this,
            "VPN · ${profile.name}",
            VpnNotify.text(this, "VPN подключён", "VPN connected"),
        )
    }

    private fun stopVpn() {
        tailRunning = false
        TunRunner.stop()
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
        if (ProxyService.isProxyRunning) {
            stopForeground(STOP_FOREGROUND_DETACH)
        } else {
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
        stopSelf()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    // Система отзывает наш VPN (например, пользователь запустил другой VPN).
    // vpnInterface уже бесполезен — останавливаем всё и сообщаем UI.
    override fun onRevoke() {
        super.onRevoke()
        log("VPN revoked by system (another VPN started?)")
        try {
            val stop = Intent(this, ProxyService::class.java).apply {
                action = ProxyService.ACTION_STOP
            }
            startService(stop)
        } catch (_: Exception) {
        }
        stopVpn()
    }

    private fun extractBinary(): File? {
        val bin = File(applicationInfo.nativeLibraryDir, "libtun2socks.so")
        if (bin.exists()) return bin
        log("tun2socks native lib not found in ${applicationInfo.nativeLibraryDir}")
        return null
    }

    private fun startLogTailer(logFile: File) {
        Thread {
            var position = if (logFile.exists()) logFile.length() else 0L
            while (tailRunning) {
                try {
                    val len = logFile.length()
                    if (len > position && logFile.exists()) {
                        val raf = RandomAccessFile(logFile, "r")
                        raf.seek(position)
                        val buf = ByteArray((len - position).toInt().coerceAtMost(64 * 1024))
                        val read = raf.read(buf)
                        raf.close()
                        position += read
                        String(buf, 0, read, Charsets.UTF_8)
                            .split("\n")
                            .filter { it.isNotBlank() }
                            .forEach { log("[tun] $it") }
                    }
                } catch (_: Exception) {
                }
                try {
                    Thread.sleep(500)
                } catch (_: InterruptedException) {
                    return@Thread
                }
            }
        }.start()
    }

}