package io.github.awgproxy

import android.Manifest
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 7)
        }
        setContent { ProxyScreen() }
    }
}

@androidx.compose.runtime.Composable
private fun ProxyScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var config by remember { mutableStateOf(ConfigStore.load(context).orEmpty()) }
    var status by remember { mutableStateOf("Остановлено") }
    var youtube by remember { mutableStateOf("Проверка YouTube не запускалась") }

    DisposableEffect(context) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                status = intent?.getStringExtra(ProxyService.EXTRA_STATUS) ?: status
                if (status == "Прокси запущен") {
                    scope.launch {
                        youtube = YouTubeChecker.check().fold(
                            onSuccess = { "YouTube доступен (задержка ${it} мс)" },
                            onFailure = { "Ошибка доступа: ${it.message}" }
                        )
                    }
                }
            }
        }
        ContextCompat.registerReceiver(
            context,
            receiver,
            IntentFilter(ProxyService.ACTION_STATUS),
            RECEIVER_NOT_EXPORTED
        )
        onDispose { context.unregisterReceiver(receiver) }
    }

    val filePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            runCatching {
                context.contentResolver.openInputStream(uri)!!
                    .bufferedReader().use { it.readText() }
            }.onSuccess { loaded ->
                config = loaded
                saveConfig(context, loaded) { message -> status = message }
            }.onFailure {
                status = "Не удалось прочитать файл: ${it.message}"
            }
        }
        val exportPicker = rememberLauncherForActivityResult(
            ActivityResultContracts.CreateDocument("text/plain")
        ) { uri ->
            if (uri != null) {
                runCatching {
                    context.contentResolver.openOutputStream(uri)!!.bufferedWriter().use {
                        it.write(ConfigStore.load(context) ?: error("Профиль не сохранён"))
                    }
                }.onSuccess {
                    status = "Профиль экспортирован"
                }.onFailure {
                    status = "Не удалось экспортировать профиль: ${it.message}"
                }
            }
        }
    }

    MaterialTheme {
        Surface(modifier = Modifier.fillMaxSize()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text("AWG Proxy", style = MaterialTheme.typography.headlineMedium)
                Text(status)
                Text("SOCKS5: 127.0.0.1:1080")
                Text("HTTP CONNECT: 127.0.0.1:8080")

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        context.startService(Intent(context, ProxyService::class.java).apply {
                            action = ProxyService.ACTION_STOP
                        })
                        status = "Остановка…"
                    }) { Text("Стоп") }
                    Button(onClick = {
                        val validation = ConfigValidator.validate(config)
                        if (validation != null) {
                            status = validation
                        } else {
                            saveConfig(context, config) { message -> status = message }
                            ContextCompat.startForegroundService(
                                context,
                                Intent(context, ProxyService::class.java).apply {
                                    action = ProxyService.ACTION_START
                                }
                            )
                            status = "Запуск…"
                        }
                    }) { Text("Старт") }
                    Button(onClick = {
                        val clipboard = context.getSystemService(ClipboardManager::class.java)
                        clipboard.setPrimaryClip(ClipData.newPlainText("SOCKS5", "127.0.0.1:1080"))
                        Toast.makeText(context, "Адрес скопирован", Toast.LENGTH_SHORT).show()
                    }) { Text("Копировать") }
                }

                Text(youtube)
                Button(onClick = {
                    youtube = "Проверка через SOCKS5…"
                    scope.launch {
                        youtube = YouTubeChecker.check().fold(
                            onSuccess = { "YouTube доступен (задержка ${it} мс)" },
                            onFailure = { "Ошибка доступа: ${it.message}" }
                        )
                    }
                }) { Text("Проверить YouTube") }

                OutlinedTextField(
                    value = config,
                    onValueChange = { config = it },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 8,
                    label = { Text("WireGuard / AWG профиль") }
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { filePicker.launch(arrayOf("*/*")) }) {
                        Text("Открыть .conf")
                    }
                    Button(onClick = {
                        val clipboard = context.getSystemService(ClipboardManager::class.java)
                        config = clipboard.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                        ConfigValidator.validate(config)?.let { status = it }
                            ?: saveConfig(context, config) { message -> status = message }
                    }) { Text("Вставить") }
                    Button(onClick = {
                        saveConfig(context, config) { message -> status = message }
                    }) { Text("Сохранить") }
                    Button(onClick = { exportPicker.launch("awg-profile.conf") }) {
                        Text("Экспорт")
                    }
                }
            }
        }
    }
}

private fun saveConfig(context: Context, text: String, onStatus: (String) -> Unit) {
    val validation = ConfigValidator.validate(text)
    if (validation != null) {
        onStatus(validation)
        return
    }
    runCatching { ConfigStore.save(context, text) }
        .onSuccess { onStatus("Профиль сохранён (зашифрован Android Keystore)") }
        .onFailure { onStatus("Не удалось сохранить профиль: ${it.message}") }
}
