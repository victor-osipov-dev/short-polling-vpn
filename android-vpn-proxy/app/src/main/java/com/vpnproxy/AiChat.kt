package com.vpnproxy

import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

private fun aiTr(en: String, ru: String): String = L.t(en, ru)

private const val AI_HISTORY_KEY = "ai_chat_history"
private const val AI_SESSION_KEY = "ai_session_id"

private fun loadAiHistory(prefs: android.content.SharedPreferences): List<AiChatMessage> {
    val raw = prefs.getString(AI_HISTORY_KEY, "") ?: ""
    if (raw.isBlank()) return emptyList()
    return try {
        val arr = JSONArray(raw)
        (0 until arr.length()).mapNotNull { i ->
            val o = arr.optJSONObject(i) ?: return@mapNotNull null
            val role = o.optString("role", "")
            val content = o.optString("content", "")
            if ((role == "user" || role == "assistant") && content.isNotBlank()) {
                AiChatMessage(role, content)
            } else null
        }
    } catch (_: Exception) {
        emptyList()
    }
}

private fun saveAiHistory(prefs: android.content.SharedPreferences, messages: List<AiChatMessage>) {
    val arr = JSONArray()
    for (m in messages.takeLast(40)) {
        arr.put(JSONObject().put("role", m.role).put("content", m.content))
    }
    prefs.edit().putString(AI_HISTORY_KEY, arr.toString()).apply()
}

@Composable
fun AiChatTab(
    configManager: ConfigManager,
    logs: SnapshotStateList<LogEntry>,
    urlStatus: List<UrlRuntimeStatus>,
    isRunning: Boolean,
) {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("vpnproxy", Context.MODE_PRIVATE) }
    val scope = rememberCoroutineScope()
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    val listState = rememberLazyListState()

    var history by remember { mutableStateOf(loadAiHistory(prefs)) }
    var input by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("") }
    var pending by remember { mutableStateOf<AiPendingAction?>(null) }
    var pendingDeferred by remember { mutableStateOf<CompletableDeferred<Boolean>?>(null) }
    var showSettings by remember { mutableStateOf(false) }
    var runtime by remember { mutableStateOf(AiRuntime.resolve(context, configManager)) }
    var lastError by remember { mutableStateOf("") }

    fun refreshRuntime() {
        runtime = AiRuntime.resolve(context, configManager)
    }

    LaunchedEffect(history.size, status) {
        if (history.isNotEmpty()) {
            listState.animateScrollToItem(history.size - 1)
        }
    }

    fun sendMessage() {
        val text = input.trim()
        if (text.isEmpty() || busy) return
        refreshRuntime()
        if (!runtime.enabled || runtime.apiKey.isBlank()) {
            lastError = runtime.disabledReason.ifBlank {
                aiTr(
                    "AI subscription is not configured. Enable it for this client in the admin panel.",
                    "ИИ-подписка не настроена. Включите её для этого клиента в админ-панели (Пользователь → AI-подписка)."
                )
            }
            return
        }
        lastError = ""
        input = ""
        busy = true
        status = aiTr("Sending…", "Отправка…")
        val prior = history
        history = history + AiChatMessage("user", text)
        saveAiHistory(prefs, history)
        val sessionId = prefs.getString(AI_SESSION_KEY, "")?.takeIf { it.isNotBlank() }
            ?: UUID.randomUUID().toString().also {
                prefs.edit().putString(AI_SESSION_KEY, it).apply()
            }
        val agent = AiAgent(context, configManager, logs.toList(), urlStatus.toList(), sessionId)
        scope.launch {
            try {
                val reply = withContext(Dispatchers.IO) {
                    agent.runTurn(
                        history = prior,
                        userText = text,
                        onProgress = { msg -> mainHandler.post { status = msg } },
                        confirm = { action ->
                            val deferred = CompletableDeferred<Boolean>()
                            withContext(Dispatchers.Main.immediate) {
                                pending = action
                                pendingDeferred = deferred
                            }
                            val ok = deferred.await()
                            withContext(Dispatchers.Main.immediate) {
                                pending = null
                                pendingDeferred = null
                            }
                            ok
                        },
                    )
                }
                history = history + AiChatMessage("assistant", reply)
                saveAiHistory(prefs, history)
            } catch (e: Exception) {
                lastError = "${e.javaClass.simpleName}: ${e.message}"
            } finally {
                busy = false
                status = ""
            }
        }
    }

    Column(
        modifier = Modifier.fillMaxSize().padding(horizontal = 10.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    "AI · ${runtime.model}",
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 13.sp,
                    maxLines = 1,
                )
                Text(
                    when {
                        !runtime.enabled -> aiTr("disabled", "выключен")
                        runtime.source == "subscription" -> aiTr("key: subscription", "ключ: из подписки")
                        runtime.source == "test" -> aiTr("key: test build", "ключ: тестовый (сборка)")
                        else -> ""
                    } + " · " + if (isRunning) aiTr("VPN on", "VPN вкл") else aiTr("VPN off", "VPN выкл"),
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
                    maxLines = 1,
                )
            }
            TextButton(onClick = { refreshRuntime(); showSettings = true }) {
                Text(aiTr("Settings", "Настройки"), fontSize = 12.sp)
            }
            TextButton(
                onClick = {
                    history = emptyList()
                    saveAiHistory(prefs, history)
                    prefs.edit().putString(AI_SESSION_KEY, UUID.randomUUID().toString()).apply()
                    lastError = ""
                },
                enabled = !busy,
            ) {
                Text(aiTr("New", "Новый"), fontSize = 12.sp)
            }
        }

        if (!runtime.enabled) {
            Text(
                runtime.disabledReason.ifBlank {
                    aiTr(
                        "AI subscription is not configured for this client.",
                        "ИИ-подписка для этого клиента не настроена."
                    )
                },
                color = MaterialTheme.colorScheme.error,
                fontSize = 12.sp,
            )
        }

        LazyColumn(
            state = listState,
            modifier = Modifier.weight(1f).fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (history.isEmpty()) {
                item {
                    Text(
                        aiTr(
                            "Ask AI to analyze network/VPN state, run diagnostics, change settings (with confirmation) or prepare a report for our server/GitHub.\n\nExamples:\n• Проверь, почему не работает VPN\n• Глубокая проверка: DPI, обрыв TLS на 16 КБ, DNS-подмена, QUIC\n• Проанализируй логи и сеть\n• Сделай отчёт и отправь на сервер",
                            "Попроси ИИ проанализировать сеть/VPN, запустить диагностику, изменить настройки (с подтверждением) или подготовить отчёт для нашего сервера/GitHub.\n\nПримеры:\n• Проверь, почему не работает VPN\n• Глубокая проверка: DPI, обрыв TLS на 16 КБ, DNS-подмена, QUIC\n• Проанализируй логи и сеть\n• Сделай отчёт и отправь на сервер"
                        ),
                        fontSize = 13.sp,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }
            itemsIndexed(history) { index, msg ->
                val isUser = msg.role == "user"
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = if (isUser) Arrangement.End else Arrangement.Start,
                ) {
                    Column(
                        modifier = Modifier
                            .widthIn(max = 330.dp)
                            .background(
                                if (isUser) MaterialTheme.colorScheme.primary.copy(alpha = 0.22f)
                                else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                                RoundedCornerShape(10.dp),
                            )
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                    ) {
                        Text(
                            if (isUser) aiTr("You", "Вы") else "AI",
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                        )
                        Text(
                            msg.content,
                            fontSize = 13.sp,
                        )
                    }
                }
            }
        }

        if (lastError.isNotBlank()) {
            Text(lastError, color = MaterialTheme.colorScheme.error, fontSize = 12.sp)
        }
        if (busy && status.isNotBlank()) {
            Text(status, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f))
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.Bottom,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            OutlinedTextField(
                value = input,
                onValueChange = { input = it },
                modifier = Modifier.weight(1f),
                placeholder = { Text(aiTr("Message AI…", "Сообщение ИИ…"), fontSize = 13.sp) },
                enabled = !busy && runtime.enabled,
                maxLines = 4,
            )
            Button(
                onClick = { sendMessage() },
                enabled = !busy && input.isNotBlank() && runtime.enabled,
            ) {
                Text(if (busy) "…" else aiTr("Send", "Отправить"), fontSize = 12.sp)
            }
        }
    }

    pending?.let { action ->
        AlertDialog(
            onDismissRequest = {
                pendingDeferred?.complete(false)
            },
            title = { Text(action.title, fontSize = 16.sp, fontWeight = FontWeight.SemiBold) },
            text = {
                Column(
                    modifier = Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState()),
                ) {
                    Text(action.detail, fontSize = 13.sp)
                }
            },
            confirmButton = {
                Button(onClick = { pendingDeferred?.complete(true) }) {
                    Text(aiTr("Confirm", "Подтвердить"))
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeferred?.complete(false) }) {
                    Text(aiTr("Cancel", "Отмена"))
                }
            },
        )
    }

    if (showSettings) {
        var pat by remember { mutableStateOf(configManager.getGithubPat()) }
        var repo by remember { mutableStateOf(configManager.getGithubRepo()) }
        AlertDialog(
            onDismissRequest = { showSettings = false },
            title = { Text(aiTr("AI settings", "Настройки ИИ")) },
            text = {
                Column(
                    modifier = Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        aiTr(
                            "AI key and model come from the VPN subscription when configured for the client.\nModel: ${runtime.model}\nKey source: ${
                                when (runtime.source) {
                                    "subscription" -> "subscription"
                                    "test" -> "test build fallback"
                                    else -> "none"
                                }
                            }",
                            "API-ключ и модель приходят из VPN-подписки, если ИИ указан для клиента.\nМодель: ${runtime.model}\nИсточник ключа: ${
                                when (runtime.source) {
                                    "subscription" -> "из подписки"
                                    "test" -> "тестовый ключ сборки"
                                    else -> "нет"
                                }
                            }"
                        ),
                        fontSize = 12.sp,
                    )
                    Text(
                        if (runtime.reportUrl.isNotBlank() && runtime.reportToken.isNotBlank())
                            aiTr("Report server: configured", "Сервер отчётов: настроен")
                        else aiTr("Report server: not configured", "Сервер отчётов: не настроен"),
                        fontSize = 12.sp,
                    )
                    Text(
                        aiTr(
                            "GitHub token (fine-grained PAT with Issues + Contents write for the repo). Stored only on this device.",
                            "GitHub-токен (fine-grained PAT с правами Issues и Contents write на репозиторий). Хранится только на этом устройстве."
                        ),
                        fontSize = 12.sp,
                    )
                    OutlinedTextField(
                        value = pat,
                        onValueChange = { pat = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("GitHub PAT") },
                        singleLine = true,
                        enabled = !busy,
                    )
                    OutlinedTextField(
                        value = repo,
                        onValueChange = { repo = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text(aiTr("Repository", "Репозиторий")) },
                        singleLine = true,
                        enabled = !busy,
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    configManager.saveGithubPat(pat)
                    configManager.saveGithubRepo(repo)
                    showSettings = false
                    refreshRuntime()
                }) {
                    Text(aiTr("Save", "Сохранить"))
                }
            },
            dismissButton = {
                TextButton(onClick = { showSettings = false }) {
                    Text(aiTr("Cancel", "Отмена"))
                }
            },
        )
    }
}
