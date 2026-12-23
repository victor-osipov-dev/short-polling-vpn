package com.vpnproxy

import android.content.Context
import android.os.Build
import android.util.Base64
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class AiChatMessage(val role: String, val content: String)

data class AiPendingAction(
    val title: String,
    val detail: String,
)

data class AiRuntimeConfig(
    val enabled: Boolean,
    val apiKey: String,
    val baseUrl: String,
    val model: String,
    val source: String,
    val reportUrl: String,
    val reportToken: String,
    val githubPat: String,
    val githubRepo: String,
    val disabledReason: String = "",
)

object AiRuntime {
    private const val DEFAULT_BASE = "https://opencode.ai/inference/go/openai/v1"
    private const val DEFAULT_MODEL = "deepseek-v4.1-flash"

    fun resolve(context: Context, cm: ConfigManager): AiRuntimeConfig {
        val sub = cm.loadAiSubscription()
        val fallback = context.getString(R.string.ai_fallback_key).trim()
        val active = cm.getActiveProfile()
        val cfg = active?.config

        var enabled = false
        var key = ""
        var base = DEFAULT_BASE
        var model = DEFAULT_MODEL
        var source = ""
        var reportToken = ""
        var reportUrl = ""
        var disabledReason = ""

        if (sub != null) {
            val subEnabled = sub.optBoolean("enabled", false)
            val subKey = sub.optString("api_key", "").trim()
            val reports = sub.optJSONObject("reports") ?: JSONObject()
            reportToken = reports.optString("token", "").trim()
            reportUrl = reports.optString("url", "").trim()
            if (subEnabled) {
                if (sub.optString("base_url", "").isNotBlank()) {
                    base = sub.optString("base_url").trim()
                }
                if (sub.optString("model", "").isNotBlank()) {
                    model = sub.optString("model").trim()
                }
                if (subKey.isNotEmpty()) {
                    enabled = true
                    key = subKey
                    source = "subscription"
                } else if (fallback.isNotEmpty()) {
                    enabled = true
                    key = fallback
                    source = "test"
                } else {
                    disabledReason = "В подписке включён ИИ, но API-ключ не задан."
                }
            } else if (sub.has("enabled")) {
                disabledReason = "ИИ-подписка отключена для этого клиента."
            }
        }
        if (!enabled && sub == null && fallback.isNotEmpty()) {
            enabled = true
            key = fallback
            source = "test"
        }

        if (reportToken.isBlank()) {
            val subUrl = cfg?.subscriptionUrl.orEmpty()
            val marker = "/sub/"
            val idx = subUrl.indexOf(marker)
            if (idx >= 0) {
                reportToken = subUrl.substring(idx + marker.length)
                    .substringBefore('?').substringBefore('#').trim('/')
            }
        }
        if (reportUrl.isBlank()) {
            val urls = cfg?.effectiveServerUrls().orEmpty()
            val preferred = urls.firstOrNull { it.contains(":8443") } ?: urls.firstOrNull().orEmpty()
            reportUrl = deriveReportUrl(preferred)
        }
        return AiRuntimeConfig(
            enabled = enabled,
            apiKey = key,
            baseUrl = base.trimEnd('/'),
            model = model.ifBlank { DEFAULT_MODEL },
            source = source,
            reportUrl = reportUrl,
            reportToken = reportToken,
            githubPat = cm.getGithubPat(),
            githubRepo = cm.getGithubRepo(),
            disabledReason = disabledReason,
        )
    }

    private fun deriveReportUrl(serverUrl: String): String {
        val raw = serverUrl.trim().trimEnd('/')
        if (raw.isBlank()) return ""
        return try {
            val u = URL(raw)
            val port = if (u.port > 0) ":${u.port}" else ""
            "${u.protocol}://${u.host}$port/ai/report"
        } catch (_: Exception) {
            ""
        }
    }
}

class AiAgent(
    private val context: Context,
    private val cm: ConfigManager,
    private val logs: List<LogEntry>,
    private val urlStatus: List<UrlRuntimeStatus>,
    private val sessionId: String,
) {
    private val appContext = context.applicationContext

    suspend fun runTurn(
        history: List<AiChatMessage>,
        userText: String,
        onProgress: (String) -> Unit = {},
        confirm: suspend (AiPendingAction) -> Boolean,
    ): String {
        val cfg = AiRuntime.resolve(context, cm)
        if (!cfg.enabled || cfg.apiKey.isBlank()) {
            return cfg.disabledReason.ifBlank {
                "ИИ-подписка не настроена. Укажите её для клиента в админ-панели (раздел «Пользователь → AI-подписка»)."
            }
        }
        val messages = JSONArray()
        messages.put(JSONObject().put("role", "system").put("content", systemPrompt(cfg)))
        for (m in history.takeLast(12)) {
            if (m.content.isBlank()) continue
            if (m.role != "user" && m.role != "assistant") continue
            messages.put(JSONObject().put("role", m.role).put("content", m.content))
        }
        messages.put(JSONObject().put("role", "user").put("content", userText))

        for (step in 0 until 8) {
            onProgress(if (step == 0) "ИИ думает…" else "ИИ анализирует результат…")
            val resp = withContext(Dispatchers.IO) { callModel(cfg, messages) }
            if (resp.error.isNotBlank()) return "Ошибка ИИ: ${resp.error}"
            val content = resp.content
            val toolCalls = resp.toolCalls
            if (toolCalls.length() == 0) {
                return content.ifBlank { "(пустой ответ модели)" }
            }
            val assistantMsg = JSONObject().apply {
                put("role", "assistant")
                put("content", if (content.isBlank()) JSONObject.NULL else content)
                put("tool_calls", toolCalls)
            }
            messages.put(assistantMsg)
            for (i in 0 until toolCalls.length()) {
                val tc = toolCalls.optJSONObject(i) ?: continue
                val id = tc.optString("id", "")
                val fn = tc.optJSONObject("function") ?: continue
                val name = fn.optString("name", "")
                val rawArgs = fn.optString("arguments", "{}")
                val args = try {
                    JSONObject(rawArgs.ifBlank { "{}" })
                } catch (_: Exception) {
                    JSONObject()
                }
                onProgress("Инструмент: $name")
                val result = try {
                    executeTool(name, args, cfg, onProgress, confirm)
                } catch (e: Exception) {
                    JSONObject().put("error", "${e.javaClass.simpleName}: ${e.message}").toString()
                }
                messages.put(JSONObject().apply {
                    put("role", "tool")
                    put("tool_call_id", id)
                    put("content", result.take(60000))
                })
            }
        }
        return "ИИ превысил лимит шагов анализа. Уточните запрос или повторите позже."
    }

    private fun systemPrompt(cfg: AiRuntimeConfig): String {
        val now = SimpleDateFormat("yyyy-MM-dd HH:mm:ss Z", Locale.US).format(Date())
        val gh = if (cfg.githubPat.isNotBlank()) "настроен (${cfg.githubRepo})" else "не настроен"
        val srv = if (cfg.reportUrl.isNotBlank() && cfg.reportToken.isNotBlank()) "настроен" else "не настроен"
        return """
Ты — встроенный ИИ-диагност VPN-приложения «Интернет» на Android. Сейчас $now.
Отвечай пользователю по-русски по умолчанию; на другом языке — только если пользователь сам пишет на нём или просит.
Ты работаешь прямо на устройстве пользователя и имеешь инструменты для чтения статуса/конфига/логов, сетевой диагностики и управления VPN.

Правила:
1. Не выдумывай факты: для анализа состояния сначала вызывай get_status, get_config, get_logs, run_diagnostics.
2. Изменения настроек, перезапуск VPN и отправка отчётов выполняются только через инструменты. Пользователь подтверждает каждое такое действие в диалоге; если он отказался — не повторяй без просьбы.
3. Диагностика: отличай блокировки DNS, TCP, TLS, HTTP, неверный маршрут и проблемы самого клиента. Сравнивай direct (физическая сеть) и tunnel (локальный VPN-прокси). Всегда вызывай run_diagnostics с deep=true (по умолчанию включено).
3a. Глубокая диагностика (поле deep в ответе run_diagnostics):
   - DNS: сравнивай system, UDP/53 (1.1.1.1, 8.8.8.8, 77.88.8.8), TCP/53, DoH direct и DoH tunnel. verdict: spoofed_or_different_ips/different_ips — прямые ответы отличаются от DoH-эталона (возможна подмена или фильтрация; учитывай CDN и разные IP); sinkhole_private_ip — подмена на приватный/служебный IP; blocked_or_nxdomain — NXDOMAIN/REFUSED/ошибка; dns_udp_timeout — UDP/53 не отвечает; udp53_blocked_tcp53_ok — UDP DNS режется, TCP/53 жив; doh_direct_blocked_tunnel_ok — DoH недоступен напрямую, но работает через VPN; baseline_weak — нет надёжного эталона, выводы осторожные.
   - SNI: на один IP отправляются TLS ClientHello с реальным SNI, google.com, example.com и без SNI. Если реальный SNI даёт timeout/reset, а подменные SNI и <none> работают — это SNI-зависимая блокировка/DPI. reset — TCP RST-инъекция; tls_error — сервер/посредник ответил TLS-алертом (путь жив, но handshake отклонён), не путать с молчаливым обрывом.
   - freeze (обрыв на 16 КБ и шейпинг): verdict complete — данные получены полностью; stalled_after_NKB_near_16KB / timeout_after_NKB / reset_after_NKB — соединение зависло или сброшено после N КБ. Обрыв около 16 КБ (16384 байта), 32 КБ или после стартовых пакетов при успешном TLS handshake — типичный признак DPI-обрыва/шейпинга; сравнивай direct и tunnel.
   - QUIC/UDP 443: state ok_version_negotiation/ok_udp_reply — UDP/443 проходит; timeout/refused/reset — QUIC блокируется. Блокировка QUIC при рабочем TCP/TLS — типичная фильтрация UDP 443.
   - Сводка: если direct сломан, а tunnel работает — VPN исправен, проблема в сети/DPI. Если ломается и tunnel — смотри профиль, сервер, маршрут или DNS внутри VPN. Не преувеличивай: ссылайся на конкретные поля и байты.
4. Отчёты: по умолчанию на русском языке. Для публикации вызывай publish_report; если пользователь не указал место, используй destination="auto" (сначала наш сервер, при недоступности — GitHub).
5. Никогда не раскрывай и не запрашивай в чате API-ключи, PSK, user secret, токены и пароли. В отчётах они должны быть отредактированы.
6. Не выполняй действий вне настроек этого VPN-приложения. Будь кратким и конкретным.
Доступно: отчёты на сервер — $srv; GitHub — $gh.
""".trimIndent()
    }

    private data class ModelResponse(
        val content: String,
        val toolCalls: JSONArray,
        val error: String,
    )

    private fun callModel(cfg: AiRuntimeConfig, messages: JSONArray): ModelResponse {
        val url = if (cfg.baseUrl.endsWith("/chat/completions")) cfg.baseUrl
        else cfg.baseUrl.trimEnd('/') + "/chat/completions"
        val body = JSONObject().apply {
            put("model", cfg.model)
            put("messages", messages)
            put("tools", toolDefinitions())
            put("tool_choice", "auto")
            put("max_tokens", 4096)
        }
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 20000
                readTimeout = 120000
                doOutput = true
                setRequestProperty("Authorization", "Bearer ${cfg.apiKey}")
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "spvpn-ai-android/1.0")
                setRequestProperty("x-opencode-session", sessionId)
            }
            OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body.toString()) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
            val text = stream?.use { input ->
                BufferedReader(InputStreamReader(input, Charsets.UTF_8)).readText()
            }.orEmpty()
            if (code !in 200..299) {
                val err = try {
                    val j = JSONObject(text)
                    val e = j.optJSONObject("error")
                    e?.optString("message")?.takeIf { it.isNotBlank() }
                        ?: e?.optString("type")
                        ?: text.take(300)
                } catch (_: Exception) {
                    text.take(300)
                }
                return ModelResponse("", JSONArray(), "HTTP $code: $err")
            }
            val j = JSONObject(text)
            val choices = j.optJSONArray("choices") ?: JSONArray()
            val message = choices.optJSONObject(0)?.optJSONObject("message")
                ?: return ModelResponse("", JSONArray(), "пустой choices в ответе API")
            val content = if (message.isNull("content")) "" else message.optString("content", "")
            val toolCalls = message.optJSONArray("tool_calls") ?: JSONArray()
            return ModelResponse(content, toolCalls, "")
        } catch (e: Exception) {
            return ModelResponse("", JSONArray(), "${e.javaClass.simpleName}: ${e.message}")
        } finally {
            try {
                conn?.disconnect()
            } catch (_: Exception) {
            }
        }
    }

    private suspend fun executeTool(
        name: String,
        args: JSONObject,
        cfg: AiRuntimeConfig,
        onProgress: (String) -> Unit,
        confirm: suspend (AiPendingAction) -> Boolean,
    ): String {
        return when (name) {
            "get_status" -> toolGetStatus(cfg)
            "get_config" -> toolGetConfig()
            "get_logs" -> toolGetLogs(args)
            "run_diagnostics" -> toolRunDiagnostics(args, onProgress)
            "select_profile" -> {
                val wanted = args.optString("profile", args.optString("profile_id", "")).trim()
                if (wanted.isBlank()) return errorJson("Укажите profile (id или имя).")
                val profiles = cm.loadProfiles()
                val matches = profiles.filter {
                    it.id.equals(wanted, true) || it.name.equals(wanted, true)
                }
                if (matches.isEmpty()) return errorJson("Профиль не найден: $wanted")
                if (matches.size > 1) return errorJson("Несколько профилей с именем $wanted; укажите profile_id.")
                val p = matches.first()
                val ok = confirm(AiPendingAction(
                    "Переключить профиль VPN",
                    "Профиль: ${p.name}\nРежим: ${p.mode}\nID: ${p.id}\n\nVPN при необходимости перезапустите отдельным действием."
                ))
                if (!ok) return cancelledJson()
                cm.selectProfile(p.id)
                "Профиль «${p.name}» (${p.mode}) выбран."
            }
            "update_profile" -> {
                val p = resolveProfileArg(args) ?: return errorJson("Профиль не найден.")
                val (updated, changes) = buildProfileUpdate(p, args)
                if (changes.isEmpty()) return errorJson("Нет допустимых изменений.")
                val ok = confirm(AiPendingAction(
                    "Изменить настройки профиля «${p.name}»",
                    changes.joinToString("\n") + "\n\nИзменения применятся сразу в конфиге; для активного VPN может понадобиться перезапуск."
                ))
                if (!ok) return cancelledJson()
                cm.updateProfile(updated)
                JSONObject().apply {
                    put("ok", true)
                    put("profile", updated.name)
                    put("changes", JSONArray(changes))
                    put("note", "Настройки сохранены. Если VPN запущен, перезапустите его.")
                }.toString()
            }
            "restart_vpn" -> {
                val was = ProxyService.isProxyRunning
                val ok = confirm(AiPendingAction(
                    "Перезапустить VPN",
                    if (was) "Текущее подключение будет остановлено и запущено заново." else "VPN будет запущен."
                ))
                if (!ok) return cancelledJson()
                withContext(Dispatchers.Main) { restartProxy(context) }
                "VPN: перезапуск запланирован (${if (was) "stop → start" else "start"})."
            }
            "reset_url_errors" -> {
                val ok = confirm(AiPendingAction(
                    "Сбросить карантин URL",
                    "Будут очищены ошибки и cooldown всех poll-URL в работающем движке."
                ))
                if (!ok) return cancelledJson()
                withContext(Dispatchers.Main) { resetUrlErrors(context) }
                "Сброс ошибок URL отправлен движку (если VPN запущен)."
            }
            "publish_report" -> toolPublishReport(args, cfg, confirm)
            else -> errorJson("Неизвестный инструмент: $name")
        }
    }

    private fun errorJson(message: String): String =
        JSONObject().put("error", message).toString()

    private fun cancelledJson(): String =
        JSONObject().put("cancelled", true).put("error", "Пользователь отменил действие").toString()

    private fun profileSummary(p: VpnProfile): JSONObject = JSONObject().apply {
        put("id", p.id)
        put("name", p.name)
        put("mode", p.mode)
        put("routing_enabled", p.config.routingEnabled)
        put("route_ru", p.config.routeRu)
        put("route_non_ru", p.config.routeNonRu)
        put("route_private", p.config.routePrivate)
    }

    private fun toolGetStatus(cfg: AiRuntimeConfig): String {
        val active = cm.getActiveProfile()
        val profiles = JSONArray()
        for (p in cm.loadProfiles()) profiles.put(profileSummary(p))
        val urlArr = JSONArray()
        val pyUrl = try {
            if (Python.isStarted()) {
                Python.getInstance().getModule("proxy_engine")
                    .callAttr("get_url_status")?.toString().orEmpty()
            } else ""
        } catch (_: Exception) {
            ""
        }
        try {
            if (pyUrl.isNotBlank()) {
                val parsed = JSONArray(pyUrl)
                for (i in 0 until parsed.length()) urlArr.put(parsed.get(i))
            }
        } catch (_: Exception) {
        }
        if (urlArr.length() == 0) {
            for (u in urlStatus) {
                urlArr.put(JSONObject().apply {
                    put("url", u.url)
                    put("enabled", u.enabled)
                    put("quarantined", u.quarantined)
                    put("cooldown_remaining", u.cooldownRemaining)
                    put("errors", u.errors)
                })
            }
        }
        val stats = try {
            if (Python.isStarted()) {
                Python.getInstance().getModule("proxy_engine")
                    .callAttr("get_stats")?.toString()?.let { JSONObject(it) } ?: JSONObject()
            } else JSONObject()
        } catch (_: Exception) {
            JSONObject()
        }
        return JSONObject().apply {
            put("vpn_running", ProxyService.isProxyRunning)
            put("active_profile", active?.let { profileSummary(it) } ?: JSONObject.NULL)
            put("profiles", profiles)
            put("server_urls", JSONArray(active?.config?.effectiveServerUrls() ?: emptyList<String>()))
            put("url_status", urlArr)
            put("engine_stats", stats)
            put("logs_count", logs.size)
            put("ai_source", if (cfg.source == "subscription") "subscription" else "test_fallback")
            put("ai_model", cfg.model)
            put("report_server_configured", cfg.reportUrl.isNotBlank() && cfg.reportToken.isNotBlank())
            put("github_configured", cfg.githubPat.isNotBlank())
            put("github_repo", cfg.githubRepo)
            put("device", JSONObject().apply {
                put("manufacturer", Build.MANUFACTURER)
                put("model", Build.MODEL)
                put("android", Build.VERSION.RELEASE)
                put("sdk", Build.VERSION.SDK_INT)
            })
            put("now", Date().toString())
        }.toString()
    }

    private fun toolGetConfig(): String {
        val active = cm.getActiveProfile() ?: return errorJson("Нет активного профиля")
        val cfg = JSONObject(active.config.toJson().toString())
        cfg.optJSONObject("security")?.put("psk", "***")
        cfg.optJSONObject("user")?.put("secret", "***")
        cfg.optJSONObject("subscription")?.let { sub ->
            val u = sub.optString("url", "")
            val i = u.indexOf("/sub/")
            if (i >= 0) sub.put("url", u.substring(0, i + 5) + "***")
        }
        cfg.remove("ai")
        cfg.put("profile_id", active.id)
        cfg.put("profile_name", active.name)
        cfg.put("profile_mode", active.mode)
        return JSONObject().apply {
            put("active_profile", cfg)
            put("routing_apps", JSONObject().apply {
                put("mode", active.routing.mode)
                put("allowed_count", active.routing.allowedApps.size)
                put("blocked_count", active.routing.blockedApps.size)
            })
            put("profiles", JSONArray().apply {
                for (p in cm.loadProfiles()) put(profileSummary(p))
            })
        }.toString()
    }

    private fun toolGetLogs(args: JSONObject): String {
        val limit = args.optInt("limit", 120).coerceIn(1, 300)
        val filter = args.optString("filter", "").trim()
        val errorsOnly = args.optBoolean("errors_only", false)
        var lines = logs.map { it.text }
        if (filter.isNotEmpty()) lines = lines.filter { it.contains(filter, ignoreCase = true) }
        if (errorsOnly) {
            lines = lines.filter {
                it.contains("error", true) || it.contains("fail", true) ||
                    it.contains("warn", true) || it.contains("exception", true) ||
                    it.contains("quarantin", true) || it.contains("timeout", true)
            }
        }
        val tail = lines.takeLast(limit).toMutableList()
        if (args.optBoolean("include_tun", true) && filter.isEmpty()) {
            try {
                val f = File(appContext.filesDir, "tun2socks.log")
                if (f.exists()) {
                    val tunTail = f.readLines().takeLast(minOf(80, limit))
                    if (tunTail.isNotEmpty()) {
                        tail.add("--- tun2socks.log (tail) ---")
                        tail.addAll(tunTail)
                    }
                }
            } catch (_: Exception) {
            }
        }
        if (tail.isEmpty()) return "Логи пусты (или нет совпадений)."
        return tail.joinToString("\n").take(30000)
    }

    private suspend fun toolRunDiagnostics(args: JSONObject, onProgress: (String) -> Unit): String {
        val active = cm.getActiveProfile()
        val cfg = active?.config
        val payload = JSONObject()
        payload.put("timeout", args.optDouble("timeout", 4.0).coerceIn(1.5, 8.0))
        val includeTunnel = args.optBoolean("include_tunnel", true)
        val socksPort = if (includeTunnel && ProxyService.isProxyRunning) {
            cfg?.socksBindPort ?: 0
        } else 0
        payload.put("socks_port", socksPort)
        val targets = args.optJSONArray("targets")
        if (targets != null && targets.length() > 0) {
            val arr = JSONArray()
            for (i in 0 until minOf(targets.length(), 8)) {
                val v = targets.opt(i)
                when (v) {
                    is JSONObject -> {
                        val host = v.optString("host", "").trim()
                        if (host.isNotBlank()) {
                            arr.put(JSONObject().apply {
                                put("host", host)
                                put("port", v.optInt("port", 443).coerceIn(1, 65535))
                                put("tls", v.optBoolean("tls", v.optInt("port", 443) != 80))
                                put("path", v.optString("path", "/"))
                            })
                        }
                    }
                    is String -> if (v.isNotBlank()) arr.put(v.trim())
                }
            }
            if (arr.length() > 0) payload.put("targets", arr)
        }
        val pollUrls = JSONArray()
        for (u in cfg?.effectiveServerUrls().orEmpty()) {
            if (u.isNotBlank()) pollUrls.put(u)
        }
        payload.put("poll_urls", pollUrls)
        val deep = args.optBoolean("deep", true)
        payload.put("deep", deep)
        if (deep) {
            fun putStringArray(key: String, max: Int) {
                val arr = args.optJSONArray(key) ?: return
                val out = JSONArray()
                for (i in 0 until minOf(arr.length(), max)) {
                    val s = arr.optString(i, "").trim()
                    if (s.isNotBlank()) out.put(s)
                }
                if (out.length() > 0) payload.put(key, out)
            }
            putStringArray("dns_domains", 6)
            putStringArray("sni_hosts", 3)
            putStringArray("quic_hosts", 3)
            val freeze = args.optJSONArray("freeze_targets")
            if (freeze != null && freeze.length() > 0) {
                val out = JSONArray()
                for (i in 0 until minOf(freeze.length(), 4)) {
                    val v = freeze.opt(i)
                    when (v) {
                        is JSONObject -> {
                            val host = v.optString("host", "").trim()
                            if (host.isNotBlank()) {
                                out.put(JSONObject().apply {
                                    put("host", host)
                                    put("port", v.optInt("port", 443).coerceIn(1, 65535))
                                    put("path", v.optString("path", "/"))
                                })
                            }
                        }
                        is String -> if (v.isNotBlank()) out.put(v.trim())
                    }
                }
                if (out.length() > 0) payload.put("freeze_targets", out)
            }
        }
        onProgress(if (deep) "Глубокая сетевая диагностика (DNS, SNI, обрыв TLS, QUIC)…" else "Сетевая диагностика…")
        val raw = withContext(Dispatchers.IO) {
            ensurePython().getModule("ai_diag").callAttr("run", payload.toString()).toString()
        }
        return raw.take(56000)
    }

    private fun resolveProfileArg(args: JSONObject): VpnProfile? {
        val wanted = args.optString("profile_id", args.optString("profile", "")).trim()
        val profiles = cm.loadProfiles()
        if (wanted.isBlank()) return cm.getActiveProfile()
        return profiles.firstOrNull { it.id.equals(wanted, true) || it.name.equals(wanted, true) }
    }

    private fun buildProfileUpdate(p: VpnProfile, args: JSONObject): Pair<VpnProfile, List<String>> {
        var cfg = p.config
        var profile = p
        val changes = mutableListOf<String>()
        if (args.has("name") && args.optString("name").trim().isNotEmpty()) {
            profile = profile.copy(name = args.optString("name").trim())
            changes += "name=${profile.name}"
        }
        if (args.has("mode")) {
            val m = args.optString("mode").trim().lowercase()
            if (m == "vpn" || m == "proxy") {
                profile = profile.copy(mode = m)
                changes += "mode=$m"
            }
        }
        if (args.has("server_urls")) {
            val arr = args.optJSONArray("server_urls")
            if (arr != null) {
                val urls = (0 until arr.length()).map { arr.optString(it).trim() }
                    .filter { it.startsWith("http://") || it.startsWith("https://") }
                if (urls.isNotEmpty()) {
                    cfg = cfg.copy(serverUrls = urls, serverUrl = urls.first())
                    changes += "server_urls=${urls.joinToString(",")}"
                }
            }
        } else if (args.has("server_url")) {
            val u = args.optString("server_url").trim()
            if (u.startsWith("http://") || u.startsWith("https://")) {
                cfg = cfg.copy(serverUrl = u, serverUrls = listOf(u))
                changes += "server_url=$u"
            }
        }
        if (args.has("disabled_urls")) {
            val arr = args.optJSONArray("disabled_urls")
            if (arr != null) {
                val urls = (0 until arr.length()).map { arr.optString(it).trim() }.filter { it.isNotEmpty() }
                cfg = cfg.copy(disabledUrls = urls)
                changes += "disabled_urls=${urls.joinToString(",")}"
            }
        }
        if (args.has("routing_enabled")) {
            val v = args.optBoolean("routing_enabled")
            cfg = cfg.copy(routingEnabled = v)
            changes += "routing_enabled=$v"
        }
        if (args.has("route_ru")) {
            cfg = cfg.copy(routeRu = args.optString("route_ru").trim())
            changes += "route_ru=${cfg.routeRu}"
        }
        if (args.has("route_non_ru")) {
            cfg = cfg.copy(routeNonRu = args.optString("route_non_ru").trim())
            changes += "route_non_ru=${cfg.routeNonRu}"
        }
        if (args.has("route_private")) {
            cfg = cfg.copy(routePrivate = args.optString("route_private").trim().ifBlank { "direct" })
            changes += "route_private=${cfg.routePrivate}"
        }
        if (args.has("poll_interval_ms")) {
            val v = args.optInt("poll_interval_ms").coerceIn(20, 5000)
            cfg = cfg.copy(pollIntervalMs = v)
            changes += "poll_interval_ms=$v"
        }
        if (args.has("poll_method")) {
            val v = args.optString("poll_method").trim().uppercase()
            if (v == "GET" || v == "POST") {
                cfg = cfg.copy(pollMethod = v)
                changes += "poll_method=$v"
            }
        }
        if (args.has("pad_polls")) {
            val v = args.optBoolean("pad_polls")
            cfg = cfg.copy(padPolls = v)
            changes += "pad_polls=$v"
        }
        if (args.has("verify_tls")) {
            val v = args.optBoolean("verify_tls")
            cfg = cfg.copy(verifyTls = v)
            changes += "verify_tls=$v"
        }
        if (args.has("logging_level")) {
            val v = args.optString("logging_level").trim().uppercase()
            if (v == "DEBUG" || v == "INFO") {
                cfg = cfg.copy(loggingLevel = v)
                changes += "logging_level=$v"
            }
        }
        return profile.copy(config = cfg) to changes
    }

    private suspend fun toolPublishReport(
        args: JSONObject,
        cfg: AiRuntimeConfig,
        confirm: suspend (AiPendingAction) -> Boolean,
    ): String {
        val title = args.optString("title", "").trim().ifBlank { "AI network report" }.take(300)
        val body = args.optString("body", "").trim()
        if (body.isBlank()) return errorJson("Пустой текст отчёта.")
        val destination = args.optString("destination", "auto").trim().lowercase()
            .let { if (it in setOf("server", "github_issue", "github_branch", "auto")) it else "auto" }
        val language = if (args.optString("language", "ru").lowercase().startsWith("en")) "en" else "ru"
        val destLabel = when (destination) {
            "server" -> "наш сервер"
            "github_issue" -> "GitHub issue (${cfg.githubRepo})"
            "github_branch" -> "ветка GitHub (${cfg.githubRepo})"
            else -> "авто (сервер → GitHub)"
        }
        val preview = buildString {
            append("Назначение: ").append(destLabel).append("\n")
            append("Язык: ").append(language).append("\n")
            append("Заголовок: ").append(title).append("\n\n")
            append(body.take(5000))
            if (body.length > 5000) append("\n… (ещё ${body.length - 5000} символов)")
        }
        if (!confirm(AiPendingAction("Отправить отчёт ИИ", preview))) return cancelledJson()
        return withContext(Dispatchers.IO) {
            val attempts = mutableListOf<String>()
            suspend fun tryServer(): String? {
                if (cfg.reportUrl.isBlank() || cfg.reportToken.isBlank()) {
                    attempts += "сервер: не настроен report URL/token"
                    return null
                }
                return try {
                    val form = listOf(
                        "title" to title,
                        "body" to body,
                        "language" to language,
                        "meta" to "android ${Build.VERSION.RELEASE}; source=${cfg.source}",
                    ).joinToString("&") { (k, v) ->
                        URLEncoder.encode(k, "UTF-8") + "=" + URLEncoder.encode(v, "UTF-8")
                    }
                    val code = httpPostForm(
                        cfg.reportUrl,
                        form,
                        mapOf("X-AI-Token" to cfg.reportToken, "User-Agent" to "spvpn-ai-android/1.0"),
                        25000,
                    )
                    val text = code.second
                    if (code.first in 200..299 && (text.contains("\"ok\": true") || text.contains("\"ok\":true"))) {
                        JSONObject().put("ok", true).put("destination", "server")
                            .put("response", text.take(500)).toString()
                    } else {
                        attempts += "сервер: HTTP ${code.first} ${text.take(160)}"
                        null
                    }
                } catch (e: Exception) {
                    attempts += "сервер: ${e.javaClass.simpleName}: ${e.message}"
                    null
                }
            }

            fun tryGithub(action: (String) -> String): String? {
                if (cfg.githubPat.isBlank()) {
                    attempts += "GitHub: PAT не настроен"
                    return null
                }
                return try {
                    action(cfg.githubPat)
                } catch (e: Exception) {
                    attempts += "GitHub: ${e.message ?: e.javaClass.simpleName}"
                    null
                }
            }

            val result: String? = when (destination) {
                "server" -> tryServer()
                "github_issue" -> tryGithub { pat -> createGithubIssue(cfg.githubRepo, pat, title, body) }
                "github_branch" -> tryGithub { pat -> createGithubBranchReport(cfg.githubRepo, pat, title, body) }
                else -> tryServer()
                    ?: tryGithub { pat -> createGithubIssue(cfg.githubRepo, pat, title, body) }
                    ?: tryGithub { pat -> createGithubBranchReport(cfg.githubRepo, pat, title, body) }
            }
            result ?: JSONObject().put("ok", false)
                .put("error", "Не удалось отправить отчёт")
                .put("attempts", JSONArray(attempts)).toString()
        }
    }

    private fun httpPostForm(
        url: String,
        form: String,
        headers: Map<String, String>,
        timeoutMs: Int,
    ): Pair<Int, String> {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 12000
            readTimeout = timeoutMs
            doOutput = true
            setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
            for ((k, v) in headers) setRequestProperty(k, v)
        }
        try {
            OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(form) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
            val text = stream?.use { BufferedReader(InputStreamReader(it, Charsets.UTF_8)).readText() }.orEmpty()
            return code to text
        } finally {
            try {
                conn.disconnect()
            } catch (_: Exception) {
            }
        }
    }

    private fun githubRequest(
        method: String,
        path: String,
        pat: String,
        body: JSONObject? = null,
    ): Pair<Int, JSONObject?> {
        val conn = (URL("https://api.github.com$path").openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 12000
            readTimeout = 25000
            setRequestProperty("Authorization", "Bearer $pat")
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("X-GitHub-Api-Version", "2022-11-28")
            setRequestProperty("User-Agent", "spvpn-ai-android/1.0")
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
        }
        try {
            if (body != null) {
                OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body.toString()) }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
            val text = stream?.use { BufferedReader(InputStreamReader(it, Charsets.UTF_8)).readText() }.orEmpty()
            val obj = try {
                if (text.isBlank()) null else JSONObject(text)
            } catch (_: Exception) {
                null
            }
            return code to obj
        } finally {
            try {
                conn.disconnect()
            } catch (_: Exception) {
            }
        }
    }

    private fun githubError(code: Int, obj: JSONObject?): String {
        val msg = obj?.optString("message", "").orEmpty()
        return "HTTP $code${if (msg.isNotBlank()) ": $msg" else ""}"
    }

    private fun createGithubIssue(repo: String, pat: String, title: String, body: String): String {
        if (!repo.matches(Regex("[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"))) {
            throw IllegalArgumentException("некорректный GitHub repo: $repo")
        }
        val (code, obj) = githubRequest(
            "POST",
            "/repos/$repo/issues",
            pat,
            JSONObject().put("title", title).put("body", body),
        )
        if (code !in 200..299) throw IllegalStateException(githubError(code, obj))
        return JSONObject().apply {
            put("ok", true)
            put("destination", "github_issue")
            put("repo", repo)
            put("number", obj?.optInt("number", 0) ?: 0)
            put("url", obj?.optString("html_url", "").orEmpty())
        }.toString()
    }

    private fun createGithubBranchReport(repo: String, pat: String, title: String, body: String): String {
        if (!repo.matches(Regex("[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"))) {
            throw IllegalArgumentException("некорректный GitHub repo: $repo")
        }
        val (rc, repoObj) = githubRequest("GET", "/repos/$repo", pat)
        if (rc !in 200..299) throw IllegalStateException(githubError(rc, repoObj))
        val defaultBranch = repoObj?.optString("default_branch", "").orEmpty().ifBlank { "main" }
        val (rc2, refObj) = githubRequest("GET", "/repos/$repo/git/ref/heads/$defaultBranch", pat)
        if (rc2 !in 200..299) throw IllegalStateException(githubError(rc2, refObj))
        val baseSha = refObj?.optJSONObject("object")?.optString("sha", "").orEmpty()
        if (baseSha.isBlank()) throw IllegalStateException("не удалось получить SHA ветки $defaultBranch")
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        val branch = "reports/ai-$stamp"
        val (rc3, refNew) = githubRequest(
            "POST",
            "/repos/$repo/git/refs",
            pat,
            JSONObject().put("ref", "refs/heads/$branch").put("sha", baseSha),
        )
        if (rc3 !in 200..299) throw IllegalStateException(githubError(rc3, refNew))
        val fileName = "reports/ai-$stamp.md"
        val content = Base64.encodeToString("$title\n\n$body\n".toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
        val (rc4, contentObj) = githubRequest(
            "PUT",
            "/repos/$repo/contents/$fileName",
            pat,
            JSONObject().apply {
                put("message", "AI report: $title".take(200))
                put("content", content)
                put("branch", branch)
            },
        )
        if (rc4 !in 200..299) throw IllegalStateException(githubError(rc4, contentObj))
        return JSONObject().apply {
            put("ok", true)
            put("destination", "github_branch")
            put("repo", repo)
            put("branch", branch)
            put("path", fileName)
            put("url", contentObj?.optJSONObject("content")?.optString("html_url", "").orEmpty())
        }.toString()
    }

    private fun ensurePython(): Python {
        if (!Python.isStarted()) {
            Python.start(AndroidPlatform(appContext))
        }
        return Python.getInstance()
    }

    companion object {
        fun toolDefinitions(): JSONArray {
            fun fn(name: String, description: String, props: JSONObject = JSONObject(), required: List<String> = emptyList()): JSONObject {
                val params = JSONObject().apply {
                    put("type", "object")
                    put("properties", props)
                    if (required.isNotEmpty()) put("required", JSONArray(required))
                }
                return JSONObject().put("type", "function").put("function", JSONObject().apply {
                    put("name", name)
                    put("description", description)
                    put("parameters", params)
                })
            }
            return JSONArray().apply {
                put(fn("get_status", "Текущее состояние VPN: активный профиль, режим, запущен ли VPN, poll-URL и их карантин, статистика движка, версия устройства. Не содержит секретов."))
                put(fn("get_config", "Санализированный конфиг активного профиля: URL серверов, маршруты, split-routing, параметры poll. Секреты отредактированы."))
                put(fn("get_logs", "Последние логи приложения/VPN (и tail tun2socks.log).", JSONObject().apply {
                    put("limit", JSONObject().put("type", "integer").put("description", "Сколько последних строк, 1..300"))
                    put("filter", JSONObject().put("type", "string").put("description", "Подстрока фильтра"))
                    put("errors_only", JSONObject().put("type", "boolean").put("description", "Только ошибки/таймауты/карантин"))
                }))
                put(fn("run_diagnostics", "Сетевые проверки с устройства: DNS, TCP, TLS и HTTP напрямую (direct) и через локальный VPN-прокси (tunnel), плюс глубокая диагностика DPI: сравнение DNS с DoH (подмена), SNI-зависимость и RST, обрыв/зависание передачи около 16/32 КБ, блокировка QUIC/UDP 443. Возвращает JSON с задержками, байтами и verdict.", JSONObject().apply {
                    put("targets", JSONObject().apply {
                        put("type", "array")
                        put("description", "Список целей: строки host:port или объекты {host, port, tls, path}. По умолчанию проверяются api.telegram.org, www.google.com, api.ipify.org, cloudflare.com.")
                        put("items", JSONObject().put("type", "string"))
                    })
                    put("include_tunnel", JSONObject().put("type", "boolean").put("description", "Проверять через локальный SOCKS VPN, если VPN запущен"))
                    put("timeout", JSONObject().put("type", "number").put("description", "Таймаут одной операции, сек (1.5..8)"))
                    put("deep", JSONObject().put("type", "boolean").put("description", "Глубокая диагностика (по умолчанию true): DNS-подмена, SNI/RST, обрыв на 16 КБ, QUIC"))
                    put("dns_domains", JSONObject().apply {
                        put("type", "array")
                        put("description", "Домены для сравнения DNS (до 6). По умолчанию api.telegram.org, rutracker.org, youtube.com, www.google.com")
                        put("items", JSONObject().put("type", "string"))
                    })
                    put("freeze_targets", JSONObject().apply {
                        put("type", "array")
                        put("description", "Цели для теста обрыва передачи (до 4): 'host:port/path' или {host,port,path}. По умолчанию speed.cloudflare.com, ash-speed.hetzner.com, proof.ovh.net, www.google.com")
                        put("items", JSONObject().put("type", "string"))
                    })
                    put("sni_hosts", JSONObject().apply {
                        put("type", "array")
                        put("description", "Хосты для SNI/RST-теста (до 3). По умолчанию example.com, ash-speed.hetzner.com, proof.ovh.net")
                        put("items", JSONObject().put("type", "string"))
                    })
                    put("quic_hosts", JSONObject().apply {
                        put("type", "array")
                        put("description", "Хосты для проверки QUIC/UDP 443 (до 3). По умолчанию www.google.com, cloudflare.com, youtube.com")
                        put("items", JSONObject().put("type", "string"))
                    })
                }))
                put(fn("select_profile", "Переключить активный VPN-профиль (требует подтверждения пользователя).", JSONObject().apply {
                    put("profile", JSONObject().put("type", "string").put("description", "ID или точное имя профиля"))
                }, listOf("profile")))
                put(fn("update_profile", "Изменить настройки VPN-профиля (требует подтверждения). Можно менять mode, name, server_url, server_urls, disabled_urls, routing_enabled, route_ru, route_non_ru, route_private, poll_interval_ms, poll_method, pad_polls, verify_tls, logging_level. Секреты недоступны.", JSONObject().apply {
                    put("profile", JSONObject().put("type", "string").put("description", "ID/имя профиля; по умолчанию активный"))
                    put("name", JSONObject().put("type", "string"))
                    put("mode", JSONObject().put("type", "string").put("description", "proxy или vpn"))
                    put("server_url", JSONObject().put("type", "string"))
                    put("server_urls", JSONObject().put("type", "array").put("items", JSONObject().put("type", "string")))
                    put("disabled_urls", JSONObject().put("type", "array").put("items", JSONObject().put("type", "string")))
                    put("routing_enabled", JSONObject().put("type", "boolean"))
                    put("route_ru", JSONObject().put("type", "string"))
                    put("route_non_ru", JSONObject().put("type", "string"))
                    put("route_private", JSONObject().put("type", "string"))
                    put("poll_interval_ms", JSONObject().put("type", "integer"))
                    put("poll_method", JSONObject().put("type", "string"))
                    put("pad_polls", JSONObject().put("type", "boolean"))
                    put("verify_tls", JSONObject().put("type", "boolean"))
                    put("logging_level", JSONObject().put("type", "string"))
                }))
                put(fn("restart_vpn", "Перезапустить VPN/прокси-сервис (требует подтверждения)."))
                put(fn("reset_url_errors", "Сбросить ошибки/карантин poll-URL в движке (требует подтверждения)."))
                put(fn("publish_report", "Опубликовать диагностический отчёт (требует подтверждения). По умолчанию язык русский. destination=auto выбирает доступный путь.", JSONObject().apply {
                    put("title", JSONObject().put("type", "string"))
                    put("body", JSONObject().put("type", "string").put("description", "Markdown-текст отчёта без секретов"))
                    put("destination", JSONObject().put("type", "string").put("description", "auto | server | github_issue | github_branch"))
                    put("language", JSONObject().put("type", "string").put("description", "ru (по умолчанию) или en"))
                }, listOf("title", "body")))
            }
        }
    }
}
