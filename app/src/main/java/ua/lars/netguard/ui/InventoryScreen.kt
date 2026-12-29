package ua.lars.netguard.ui

import android.content.Intent
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import ua.lars.netguard.data.DeviceType
import ua.lars.netguard.data.Mac
import ua.lars.netguard.data.NetDevice
import ua.lars.netguard.data.SeekEvent
import ua.lars.netguard.vm.InventoryState
import ua.lars.netguard.vm.InventoryViewModel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val Unknown = Color(0xFFF97316)
private val Known = Color(0xFF22C55E)

private fun vendorLabel(d: NetDevice): String? = d.vendor?.let {
    val m = d.model?.takeIf { m -> !m.startsWith(it, true) && !d.title.contains(m, true) }
    listOfNotNull(it, m).joinToString(" ") + if (d.vendorSure) "" else " (ймовірно)"
}

private fun time(ms: Long): String = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(ms))

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InventoryScreen(vm: InventoryViewModel, onBack: () -> Unit) {
    val s by vm.state.collectAsState()
    val ctx = LocalContext.current
    var filter by rememberSaveable { mutableStateOf("all") }
    val back = { vm.leave(); onBack() }
    BackHandler(onBack = back)

    // Поки слухаємо, екран не гасне: інакше Android приспить застосунок
    val view = LocalView.current
    DisposableEffect(s.isWatching) {
        view.keepScreenOn = s.isWatching
        onDispose { view.keepScreenOn = false }
    }

    val shown = s.devices.filter {
        when (filter) {
            "unknown" -> !it.known
            "phones" -> it.type == DeviceType.PHONE
            "seek" -> it.seeks.isNotEmpty()
            else -> true
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = back) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Назад")
                    }
                },
                title = {
                    Column {
                        Text("Хто в мережі", fontWeight = FontWeight.Bold)
                        s.subnet?.let { Text(it, style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace) }
                    }
                },
                actions = {
                    if ((s.devices.isNotEmpty() || s.seeks.isNotEmpty()) && !s.isScanning) {
                        IconButton(onClick = {
                            val send = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_TEXT, inventoryReport(s))
                            }
                            ctx.startActivity(Intent.createChooser(send, "Поділитися списком"))
                        }) { Icon(Icons.Filled.Share, contentDescription = "Поділитися списком") }
                    }
                }
            )
        }
    ) { pad ->
        LazyColumn(
            Modifier.fillMaxSize().padding(pad).padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                if (s.isScanning) {
                    OutlinedButton(onClick = vm::stopScan, enabled = !s.stopping, modifier = Modifier.fillMaxWidth()) {
                        Text(if (s.stopping) "Зупиняю…" else "Зупинити")
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(s.step, style = MaterialTheme.typography.labelMedium)
                    Spacer(Modifier.height(4.dp))
                    LinearProgressIndicator(progress = { s.progress.coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth())
                } else {
                    Button(onClick = vm::startScan, modifier = Modifier.fillMaxWidth()) {
                        Text(if (s.devices.isEmpty()) "Знайти всі пристрої" else "Перевірити ще раз")
                    }
                }
            }
            s.message?.let { m -> item { Text(m, style = MaterialTheme.typography.bodySmall, color = Unknown) } }

            item { WatchCard(s, vm::startWatch, vm::stopWatch, vm::setAskModels) }

            if (s.devices.isNotEmpty()) {
                item {
                    Row(
                        Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        listOf(
                            "all" to "Усі ${s.devices.size}",
                            "unknown" to "Невідомі ${s.devices.count { !it.known }}",
                            "phones" to "Телефони ${s.devices.count { it.type == DeviceType.PHONE }}",
                            "seek" to "Шукали ТВ ${s.devices.count { it.seeks.isNotEmpty() }}"
                        ).forEach { (id, label) ->
                            FilterChip(selected = filter == id, onClick = { filter = id }, label = { Text(label) })
                        }
                    }
                }
                items(shown, key = { it.ip }) { d -> NetDeviceCard(d) { vm.setKnown(d.ip, !d.known) } }
                if (!s.isScanning && s.devices.any { !it.known }) {
                    item {
                        TextButton(onClick = vm::markAllKnown, modifier = Modifier.fillMaxWidth()) {
                            Text("Позначити всі ${s.devices.size} як свої")
                        }
                    }
                }
            }
            item { Spacer(Modifier.height(24.dp)) }
        }
    }
}

@Composable
private fun WatchCard(s: InventoryState, onStart: () -> Unit, onStop: () -> Unit, onAskModels: (Boolean) -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(16.dp)) {
            Text("Хто шукає телевізор", fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(4.dp))
            Text(
                if (s.isWatching) "Слухаю мережу. Лишіть цей екран відкритим, доки запит на телевізорі не з'явиться знову."
                else "Показує, з якого пристрою надходять запити YouTube, Google Cast, AirPlay. " +
                    "Такі запити шлють і звичайні телефони, коли відкривають YouTube.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
            )
            Spacer(Modifier.height(8.dp))
            if (s.isWatching) OutlinedButton(onClick = onStop) { Text("Зупинити") }
            else Button(onClick = onStart) { Text("Слухати") }
            Row(Modifier.padding(top = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Запитувати точну модель", style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "Відповідає телефонам, що шукають ТВ, і читає модель з їхнього запиту. " +
                            "На них може з'явитися пристрій «NetGuard». Лише у власній мережі.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
                    )
                }
                Switch(checked = s.askModels, onCheckedChange = onAskModels)
            }
            s.seeks.take(30).forEach { SeekRow(it, s.devices.firstOrNull { d -> d.ip == it.ip }) }
        }
    }
}

@Composable
private fun SeekRow(e: SeekEvent, d: NetDevice?) {
    Column(Modifier.padding(top = 10.dp)) {
        Text(
            "${time(e.lastAt)}  " + when {
                d?.type == DeviceType.ROUTER -> "Пристрій з іншої підмережі (через ${d.title})"
                else -> d?.title ?: "Пристрій"
            },
            fontWeight = FontWeight.SemiBold,
            color = if (d?.known == true && d.type != DeviceType.ROUTER) Known else Unknown
        )
        Text(
            listOfNotNull(e.ip, d?.let(::vendorLabel), e.seek.uaLabel).joinToString(" • ") + if (e.count > 1) " • запитів: ${e.count}" else "",
            style = MaterialTheme.typography.bodySmall
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NetDeviceCard(d: NetDevice, onToggleKnown: () -> Unit) {
    var open by rememberSaveable(d.ip) { mutableStateOf(false) }
    val color = if (d.known) Known else Unknown
    Card(
        onClick = { open = !open },
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(deviceIcon(d.type), contentDescription = null, tint = color, modifier = Modifier.size(28.dp))
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(d.title, fontWeight = FontWeight.SemiBold)
                    Text(
                        listOfNotNull(d.ip, vendorLabel(d), d.type.uaLabel).joinToString(" • "),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
                    )
                    if (d.seeks.isNotEmpty()) {
                        Text(
                            "Шукав: ${d.seeks.joinToString(", ") { it.uaLabel }}",
                            style = MaterialTheme.typography.bodySmall,
                            color = Unknown
                        )
                    }
                }
                if (!d.isSelf) {
                    FilterChip(
                        selected = d.known,
                        onClick = onToggleKnown,
                        label = { Text(if (d.known) "Свій" else "Невідомий") }
                    )
                }
            }
            if (open) {
                Spacer(Modifier.height(8.dp))
                (listOfNotNull(
                    d.model?.let { "Модель: $it" },
                    d.mac?.let { "MAC: $it" + if (Mac.isRandom(it)) " (випадковий, вендора за ним не видно)" else "" },
                    if (d.isSelf) null else "Як знайдено: ${d.seenBy.uaLabel}"
                ) + d.reasons).forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
            }
        }
    }
}

private fun inventoryReport(s: InventoryState): String = buildString {
    appendLine("NetGuard — пристрої в мережі ${s.subnet.orEmpty()}")
    s.finishedAt?.let { appendLine("Час: ${SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault()).format(Date(it))}") }
    appendLine("Усього: ${s.devices.size}, невідомих: ${s.devices.count { !it.known }}")
    appendLine()
    s.devices.forEach { d ->
        append(if (d.known) "[свій] " else "[?] ")
        append("${d.ip} — ${d.title} (${d.type.uaLabel})")
        vendorLabel(d)?.let { append(", $it") }
        d.mac?.let { append(", MAC $it") }
        if (d.seeks.isNotEmpty()) append(", шукав: ${d.seeks.joinToString(", ") { it.uaLabel }}")
        appendLine()
    }
    if (s.seeks.isNotEmpty()) {
        appendLine()
        appendLine("Хто шукав телевізор:")
        s.seeks.forEach { appendLine("${time(it.lastAt)} ${it.ip} — ${it.seek.uaLabel} (запитів: ${it.count})") }
    }
}
