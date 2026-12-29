package ua.lars.netguard.ui

import android.content.Intent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.MyLocation
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Switch
import androidx.compose.material3.TextButton
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import ua.lars.netguard.data.CveVerdict
import ua.lars.netguard.data.Exposure
import ua.lars.netguard.data.Finding
import ua.lars.netguard.data.gradeOf
import ua.lars.netguard.report.ReportBuilder
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import ua.lars.netguard.data.Cve
import ua.lars.netguard.data.ScanPhase
import ua.lars.netguard.data.ScanUiState
import ua.lars.netguard.data.ScannedDevice
import ua.lars.netguard.vm.InventoryViewModel
import ua.lars.netguard.vm.ScanViewModel

@Composable
fun AppRoot() {
    val vm: ScanViewModel = viewModel()
    val state by vm.state.collectAsState()
    val inventoryVm: InventoryViewModel = viewModel()
    // Маршрут: "scan" | "inventory" | "settings" | "detail:<ip>"
    var route by rememberSaveable { mutableStateOf("scan") }

    val scanScreen: @Composable () -> Unit = {
        ScanScreen(
            state = state,
            onStart = vm::startScan,
            onStop = vm::stopScan,
            onSettings = { route = "settings" },
            onInventory = { route = "inventory" },
            onDevice = { route = "detail:${it.ip}" },
            onTargetChange = vm::onTargetChange,
            onResetTarget = { vm.refreshNetwork(resetTarget = true) },
            onCredCheck = vm::runCredentialCheck,
            credAck = vm.settings.credCheckAck,
            onAckCred = { vm.settings.credCheckAck = true }
        )
    }

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        when {
            route == "inventory" -> InventoryScreen(inventoryVm) { route = "scan" }
            route == "settings" -> SettingsScreen(vm) { route = "scan" }
            route.startsWith("detail:") -> {
                val ip = route.removePrefix("detail:")
                val device = state.devices.firstOrNull { it.ip == ip }
                if (device != null) {
                    DeviceDetailScreen(
                        d = device,
                        onBack = { route = "scan" },
                        onOverride = { v, m, f -> vm.applyOverride(device.ip, v, m, f) },
                        onCredCheck = { vm.runCredentialCheckFor(device.ip) },
                        credAck = vm.settings.credCheckAck,
                        onAckCred = { vm.settings.credCheckAck = true }
                    )
                } else scanScreen()
            }
            else -> scanScreen()
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ScanScreen(
    state: ScanUiState,
    onStart: () -> Unit,
    onStop: () -> Unit,
    onSettings: () -> Unit,
    onInventory: () -> Unit,
    onDevice: (ScannedDevice) -> Unit,
    onTargetChange: (String) -> Unit,
    onResetTarget: () -> Unit,
    onCredCheck: () -> Unit,
    credAck: Boolean,
    onAckCred: () -> Unit
) {
    val ctx = LocalContext.current
    var showCredConfirm by remember { mutableStateOf(false) }
    if (showCredConfirm) {
        CredConfirmDialog(
            onDismiss = { showCredConfirm = false },
            onConfirm = { showCredConfirm = false; onAckCred(); onCredCheck() }
        )
    }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("NetGuard", fontWeight = FontWeight.Bold)
                        Text(
                            "Аудит безпеки мережі",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.6f)
                        )
                    }
                },
                actions = {
                    if (state.devices.isNotEmpty() && !state.isScanning) {
                        IconButton(onClick = {
                            val send = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_SUBJECT, "NetGuard — звіт аудиту")
                                putExtra(Intent.EXTRA_TEXT, ReportBuilder.build(state))
                            }
                            ctx.startActivity(Intent.createChooser(send, "Поділитися звітом"))
                        }) {
                            Icon(Icons.Filled.Share, contentDescription = "Поділитися звітом")
                        }
                    }
                    IconButton(onClick = onSettings) {
                        Icon(Icons.Filled.Settings, contentDescription = "Налаштування")
                    }
                }
            )
        }
    ) { pad ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .padding(horizontal = 16.dp)
        ) {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                item { NetworkHeader(state) }
                item { TargetInput(state, onTargetChange, onResetTarget) }
                item { ScanControls(state, onStart, onStop) }
                if (!state.isScanning) {
                    item {
                        OutlinedButton(onClick = onInventory, modifier = Modifier.fillMaxWidth()) {
                            Icon(Icons.Filled.Devices, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Хто в мережі та хто шукає ТВ")
                        }
                    }
                }
                if (state.devices.isNotEmpty() && !state.isScanning) {
                    item { NetworkSummary(state) }
                    item {
                        val anyChecked = state.devices.any { it.credScanDone }
                        OutlinedButton(
                            onClick = { if (credAck) onCredCheck() else showCredConfirm = true },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Filled.Key, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(if (anyChecked) "Перевірити паролі ще раз" else "Перевірити заводські паролі")
                        }
                    }
                }
                if (state.devices.isEmpty() && !state.isScanning) {
                    item { EmptyState(state.message) }
                } else {
                    items(state.devices, key = { it.ip }) { d ->
                        DeviceCard(d) { onDevice(d) }
                    }
                }
                item { Spacer(Modifier.height(24.dp)) }
            }
        }
    }
}

@Composable
private fun CredConfirmDialog(onDismiss: () -> Unit, onConfirm: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Filled.Warning, contentDescription = null, tint = Color(0xFFF97316)) },
        title = { Text("Перевірка заводських паролів") },
        text = {
            Text(
                "Цей етап реально намагається увійти на знайдені пристрої, підставляючи лише " +
                    "стандартні заводські паролі з інструкцій (наприклад admin/admin). Він не перебирає " +
                    "паролі за словником і нічого не змінює на пристрої — лише показує, де пароль із коробки " +
                    "не змінили.\n\nЗапускайте тільки у ВЛАСНІЙ мережі. У чужій мережі це може бути незаконним."
            )
        },
        confirmButton = { TextButton(onClick = onConfirm) { Text("Розумію, перевірити") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Скасувати") } }
    )
}

@Composable
private fun TargetInput(state: ScanUiState, onChange: (String) -> Unit, onReset: () -> Unit) {
    OutlinedTextField(
        value = state.targetInput,
        onValueChange = onChange,
        enabled = !state.isScanning,
        label = { Text("Ціль: IP, діапазон або підмережа") },
        placeholder = { Text("192.168.1.0/24, 10.0.0.5-60, 192.168.0.1") },
        singleLine = true,
        isError = state.targetError != null,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
        supportingText = {
            Text(
                state.targetError ?: if (state.targetHostCount > 0) "Адрес до перевірки: ${state.targetHostCount}" else
                    "Порожньо — натисніть ⌖, щоб підставити вашу мережу"
            )
        },
        trailingIcon = {
            IconButton(onClick = onReset, enabled = !state.isScanning) {
                Icon(Icons.Filled.MyLocation, contentDescription = "Підставити мою мережу")
            }
        },
        textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace),
        modifier = Modifier.fillMaxWidth()
    )
}

@Composable
private fun NetworkSummary(state: ScanUiState) {
    val score = state.networkScore ?: return
    val ds = state.devices
    val color = when {
        score >= 90 -> riskColor(ua.lars.netguard.data.RiskLevel.LOW)
        score >= 60 -> riskColor(ua.lars.netguard.data.RiskLevel.MEDIUM)
        score >= 40 -> riskColor(ua.lars.netguard.data.RiskLevel.HIGH)
        else -> riskColor(ua.lars.netguard.data.RiskLevel.CRITICAL)
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier.size(64.dp).clip(RoundedCornerShape(16.dp)).bg(color.copy(alpha = 0.18f)),
                contentAlignment = Alignment.Center
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(gradeOf(score), color = color, fontWeight = FontWeight.Black, style = MaterialTheme.typography.headlineMedium)
                    Text("$score/100", color = color, style = MaterialTheme.typography.labelSmall)
                }
            }
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text("Оцінка безпеки мережі", fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(4.dp))
                SummaryLine("Підтверджені CVE", ds.sumOf { it.confirmedCount })
                SummaryLine("Ймовірні CVE", ds.sumOf { it.likelyCount })
                SummaryLine("Активно експлуатуються (KEV)", ds.sumOf { it.kevCount })
                SummaryLine("Проблеми конфігурації", ds.sumOf { it.findings.size })
                val weak = ds.count { it.weakCreds.isNotEmpty() }
                if (weak > 0) SummaryLine("⚠ Заводський пароль", weak)
                SummaryLine("Відсіяно як неактуальні", ds.sumOf { it.dismissedCves.size })
            }
        }
    }
}

@Composable
private fun SummaryLine(label: String, value: Int) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f))
        Text("$value", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun NetworkHeader(state: ScanUiState) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(16.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                InfoPair("Підмережа", state.subnet ?: "—")
                InfoPair("Шлюз", state.gatewayIp ?: "—")
            }
            Spacer(Modifier.height(8.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                InfoPair("Ваш IP", state.localIp ?: "—")
                InfoPair("Знайдено", "${state.devices.size}")
            }
        }
    }
}

@Composable
private fun InfoPair(label: String, value: String) {
    Column {
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
        )
        Text(value, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun ScanControls(state: ScanUiState, onStart: () -> Unit, onStop: () -> Unit) {
    Column {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (state.isScanning) {
                OutlinedButton(onClick = onStop) {
                    Icon(Icons.Filled.Stop, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Зупинити")
                }
            } else {
                Button(onClick = onStart, modifier = Modifier.fillMaxWidth()) {
                    Icon(Icons.Filled.Refresh, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Сканувати")
                }
            }
        }
        if (state.isScanning) {
            Spacer(Modifier.height(10.dp))
            PhaseIndicator(state.phase)
        }
    }
}

@Composable
private fun PhaseIndicator(phase: ScanPhase) {
    val (label, progress) = when (phase) {
        is ScanPhase.Discovering ->
            "Пошук пристроїв… ${phase.checked}/${phase.total}" to
                (phase.checked.toFloat() / phase.total.coerceAtLeast(1))
        is ScanPhase.Fingerprinting ->
            "Визначення пристроїв… ${phase.done}/${phase.total}" to
                (phase.done.toFloat() / phase.total.coerceAtLeast(1))
        is ScanPhase.CheckingCve ->
            "Перевірка вразливостей (CVE)… ${phase.done}/${phase.total}" to
                (phase.done.toFloat() / phase.total.coerceAtLeast(1))
        is ScanPhase.CredCheck ->
            "Перевірка заводських паролів… ${phase.done}/${phase.total}" to
                (phase.done.toFloat() / phase.total.coerceAtLeast(1))
        ScanPhase.Enriching -> "Оцінка ймовірності експлуатації (EPSS)…" to 0.97f
        ScanPhase.Done -> "Готово" to 1f
        ScanPhase.Idle -> "" to 0f
    }
    Column {
        Text(label, style = MaterialTheme.typography.labelMedium)
        Spacer(Modifier.height(4.dp))
        LinearProgressIndicator(
            progress = { progress.coerceIn(0f, 1f) },
            modifier = Modifier.fillMaxWidth()
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DeviceCard(d: ScannedDevice, onClick: () -> Unit) {
    Card(
        onClick = onClick,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .bg(riskColor(d.risk).copy(alpha = 0.15f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    deviceIcon(d.type),
                    contentDescription = null,
                    tint = riskColor(d.risk)
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    d.title,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    buildString {
                        append(d.ip)
                        if (d.isGateway) append("  • шлюз")
                        append("  • ${d.type.uaLabel}")
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    fontFamily = FontFamily.Monospace
                )
                d.firmware?.let {
                    Text(
                        "Прошивка: $it",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                    )
                }
            }
            Spacer(Modifier.width(8.dp))
            TrailingStatus(d)
        }
    }
}

@Composable
private fun TrailingStatus(d: ScannedDevice) {
    Column(horizontalAlignment = Alignment.End) {
        when {
            d.cveLoading -> CircularProgressIndicator(
                modifier = Modifier.size(22.dp),
                strokeWidth = 2.dp
            )
            d.credScanning -> RiskPill("…", Color(0xFF64748B))
            d.weakCreds.isNotEmpty() -> RiskPill("ПАРОЛЬ!", Color(0xFFDC2626))
            d.cveError != null -> RiskPill("?", Color(0xFF64748B))
            d.confirmedCount > 0 -> RiskPill("${d.confirmedCount} CVE ✓", riskColor(d.risk))
            d.likelyCount > 0 -> RiskPill("${d.likelyCount} CVE ?", riskColor(d.risk))
            d.findings.isNotEmpty() -> RiskPill("${d.findings.size} ⚠", riskColor(d.risk))
            d.cves.isNotEmpty() -> RiskPill("${d.cves.size} перев.", Color(0xFF64748B))
            d.cveKeyword == null -> RiskPill("—", Color(0xFF64748B))
            else -> RiskPill("0", riskColor(d.risk))
        }
        Spacer(Modifier.height(4.dp))
        Text(
            riskLabel(d.risk),
            style = MaterialTheme.typography.labelSmall,
            color = riskColor(d.risk),
            fontWeight = FontWeight.Medium
        )
    }
}

@Composable
private fun RiskPill(text: String, color: Color) {
    Box(
        Modifier
            .clip(RoundedCornerShape(50))
            .bg(color.copy(alpha = 0.18f))
            .padding(horizontal = 10.dp, vertical = 4.dp)
    ) {
        Text(text, color = color, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelMedium)
    }
}

@Composable
private fun EmptyState(message: String?) {
    Box(Modifier.fillMaxWidth().padding(vertical = 32.dp), contentAlignment = Alignment.Center) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                message ?: "Перевірте ціль і натисніть «Сканувати»",
                color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.6f)
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DeviceDetailScreen(
    d: ScannedDevice,
    onBack: () -> Unit,
    onOverride: (vendor: String, model: String, firmware: String) -> Unit,
    onCredCheck: () -> Unit,
    credAck: Boolean,
    onAckCred: () -> Unit
) {
    val uri = LocalUriHandler.current
    var showEdit by remember { mutableStateOf(false) }
    var showCredConfirm by remember { mutableStateOf(false) }
    // фільтр списку CVE: null = усі релевантні
    var filter by rememberSaveable { mutableStateOf<String?>(null) }

    if (showEdit) {
        OverrideDialog(d, onDismiss = { showEdit = false }) { v, m, f ->
            showEdit = false
            onOverride(v, m, f)
        }
    }
    if (showCredConfirm) {
        CredConfirmDialog(
            onDismiss = { showCredConfirm = false },
            onConfirm = { showCredConfirm = false; onAckCred(); onCredCheck() }
        )
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Назад")
                    }
                },
                title = { Text(d.title, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                actions = {
                    IconButton(onClick = { showEdit = true }) {
                        Icon(Icons.Filled.Edit, contentDescription = "Уточнити модель і прошивку")
                    }
                }
            )
        }
    ) { pad ->
        LazyColumn(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(Modifier.padding(16.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(riskLabel(d.risk), color = riskColor(d.risk), fontWeight = FontWeight.Bold)
                                Text(
                                    "Оцінка ${d.score}/100 (${gradeOf(d.score)})",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
                                )
                            }
                            OutlinedButton(onClick = { showEdit = true }) { Text("Уточнити") }
                        }
                        Spacer(Modifier.height(8.dp))
                        HorizontalDivider()
                        Spacer(Modifier.height(8.dp))
                        DetailRow("IP", d.ip)
                        d.hostname?.let { DetailRow("Ім'я хоста", it) }
                        DetailRow("Тип", d.type.uaLabel)
                        DetailRow("Вендор", d.vendor ?: "невідомо")
                        DetailRow("Модель", d.model ?: "невідомо")
                        DetailRow("Прошивка", (d.firmware ?: "невідомо") + if (d.manualOverride) " ✎" else "")
                        if (d.firmware == null || d.model == null) {
                            Spacer(Modifier.height(6.dp))
                            Text(
                                "Без точної моделі й прошивки звірка CVE неповна. Натисніть «Уточнити» і впишіть дані " +
                                    "з веб-інтерфейсу чи наклейки — перевірка перерахується під ваш пристрій.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
                            )
                        }
                    }
                }
            }

            item {
                val label = when {
                    d.credScanning -> "Перевірка паролів…"
                    d.credScanDone -> "Перевірити паролі ще раз"
                    else -> "Перевірити заводські паролі"
                }
                OutlinedButton(
                    onClick = { if (credAck) onCredCheck() else showCredConfirm = true },
                    enabled = !d.credScanning,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Filled.Key, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(label)
                }
            }

            if (d.weakCreds.isNotEmpty()) {
                item { SectionTitle("Заводський пароль (${d.weakCreds.size})") }
                items(d.weakCreds, key = { "w-" + it.service + it.port }) { w ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = Color(0xFFDC2626).copy(alpha = 0.12f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(Modifier.padding(14.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text("${w.service} · порт ${w.port}", fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                                RiskPill("КРИТИЧНО", Color(0xFFDC2626))
                            }
                            Spacer(Modifier.height(6.dp))
                            Text("Підходить пара: ${w.shown}", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                            Spacer(Modifier.height(6.dp))
                            Text(
                                "Пристрій приймає заводський пароль — його має будь-хто з інструкції. " +
                                    "Негайно змініть пароль адміністратора на складний і унікальний.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                }
            } else if (d.credScanDone) {
                item {
                    Text(
                        "Заводських паролів не виявлено.",
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFF22C55E)
                    )
                }
            }

            if (d.findings.isNotEmpty()) {
                item { SectionTitle("Проблеми конфігурації (${d.findings.size})") }
                items(d.findings, key = { "f-" + it.id }) { FindingCard(it) }
            }

            item { SectionTitle("Відкриті порти (${d.openPorts.size})") }
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(Modifier.padding(16.dp).fillMaxWidth()) {
                        if (d.openPorts.isEmpty()) Text("—")
                        d.openPorts.forEach {
                            Text(
                                "${it.port}/tcp  ${it.service}",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                    }
                }
            }
            if (d.evidence.isNotEmpty()) {
                item { SectionTitle("Ознаки") }
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(Modifier.padding(16.dp).fillMaxWidth()) {
                            d.evidence.forEach {
                                Text("• $it", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            }

            item { SectionTitle("Вразливості (CVE)") }
            when {
                d.cveLoading -> item { Text("Завантаження та звірка CVE…") }
                d.cveError != null -> item { Text(d.cveError.orEmpty(), color = severityColor("HIGH")) }
                d.cveKeyword == null -> item {
                    Text(
                        "Вендор не визначений — автоматичний пошук CVE неможливий. " +
                            "Натисніть «Уточнити» і вкажіть вендора, модель і прошивку.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.7f)
                    )
                }
                else -> {
                    item {
                        Row(
                            Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            FilterChip(selected = filter == null, onClick = { filter = null },
                                label = { Text("Актуальні ${d.cves.size}") })
                            FilterChip(selected = filter == "C", onClick = { filter = "C" },
                                label = { Text("Підтв. ${d.confirmedCount}") })
                            FilterChip(selected = filter == "L", onClick = { filter = "L" },
                                label = { Text("Ймовірні ${d.likelyCount}") })
                            FilterChip(selected = filter == "K", onClick = { filter = "K" },
                                label = { Text("Перевірити ${d.checkCount}") })
                            FilterChip(selected = filter == "N", onClick = { filter = "N" },
                                label = { Text("Відсіяні ${d.dismissedCves.size}") })
                        }
                    }
                    val list = when (filter) {
                        "C" -> d.cves.filter { it.verdict == CveVerdict.CONFIRMED }
                        "L" -> d.cves.filter { it.verdict == CveVerdict.LIKELY }
                        "K" -> d.cves.filter { it.verdict == CveVerdict.CHECK }
                        "N" -> d.dismissedCves
                        else -> d.cves
                    }
                    if (list.isEmpty()) {
                        item {
                            Text(
                                if (filter == null) "Актуальних для цього пристрою CVE за обраний період не знайдено." +
                                    (if (d.dismissedCves.isNotEmpty()) " Відсіяно ${d.dismissedCves.size} — дивіться «Відсіяні»." else "")
                                else "Порожньо.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                    items(list, key = { "c-" + it.id }) { cve ->
                        CveCard(cve) { uri.openUri(cve.url) }
                    }
                    if (d.otherProductsSkipped > 0) {
                        item {
                            Text(
                                "Ще ${d.otherProductsSkipped} CVE стосуються інших продуктів цього вендора — не показано.",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.6f)
                            )
                        }
                    }
                }
            }
            item { Spacer(Modifier.height(24.dp)) }
        }
    }
}

@Composable
private fun OverrideDialog(d: ScannedDevice, onDismiss: () -> Unit, onApply: (String, String, String) -> Unit) {
    var vendor by remember { mutableStateOf(d.vendor.orEmpty()) }
    var model by remember { mutableStateOf(d.model.orEmpty()) }
    var fw by remember { mutableStateOf(d.firmware.orEmpty()) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Уточнити пристрій") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Впишіть дані з веб-інтерфейсу (Система → Інформація) або з наклейки. " +
                        "CVE перезвіряться саме під цю модель і версію.",
                    style = MaterialTheme.typography.bodySmall
                )
                OutlinedTextField(vendor, { vendor = it }, label = { Text("Вендор (Hikvision, MikroTik…)") }, singleLine = true)
                OutlinedTextField(model, { model = it }, label = { Text("Модель (DS-2CD2143G0-I, RB4011…)") }, singleLine = true)
                OutlinedTextField(fw, { fw = it }, label = { Text("Прошивка (V5.5.82, 7.14.3…)") }, singleLine = true)
            }
        },
        confirmButton = {
            TextButton(onClick = { onApply(vendor, model, fw) }, enabled = vendor.isNotBlank()) { Text("Перевірити") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Скасувати") } }
    )
}

@Composable
private fun FindingCard(f: Finding) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(14.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(f.title, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                Spacer(Modifier.width(8.dp))
                RiskPill(riskLabel(f.severity), riskColor(f.severity))
            }
            Spacer(Modifier.height(4.dp))
            Text(f.detail, style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(6.dp))
            Text("Що зробити: ${f.fix}", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun CveCard(cve: Cve, onOpen: () -> Unit) {
    val verdictColor = when (cve.verdict) {
        CveVerdict.CONFIRMED -> Color(0xFFEF4444)
        CveVerdict.LIKELY -> Color(0xFFF97316)
        CveVerdict.CHECK -> Color(0xFF64748B)
        CveVerdict.NOT_AFFECTED -> Color(0xFF22C55E)
    }
    Card(
        onClick = onOpen,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(14.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(cve.id, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                RiskPill(
                    cve.cvss?.let { "%.1f".format(it) } ?: cve.severity,
                    severityColor(cve.severity)
                )
            }
            Spacer(Modifier.height(6.dp))
            Row(
                Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                RiskPill(cve.verdict.uaLabel, verdictColor)
                if (cve.kev) RiskPill("Експлуатується (KEV)", Color(0xFFDC2626))
                cve.epss?.let { RiskPill("EPSS %.0f%%".format(it * 100), if (it >= 0.1) Color(0xFFF97316) else Color(0xFF64748B)) }
                val expColor = when (cve.exposure) {
                    Exposure.EXPOSED -> Color(0xFFF97316)
                    Exposure.NOT_EXPOSED, Exposure.LOCAL_ONLY -> Color(0xFF22C55E)
                    Exposure.UNKNOWN -> Color(0xFF64748B)
                }
                RiskPill(cve.exposure.uaLabel, expColor)
            }
            Spacer(Modifier.height(6.dp))
            cve.reasons.forEach {
                Text("→ $it", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
            }
            cve.fixedIn?.let {
                Text(
                    "Виправлено у версії $it — оновіть прошивку до неї або новішої",
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFF22C55E),
                    fontWeight = FontWeight.Medium
                )
            }
            Spacer(Modifier.height(4.dp))
            Text(
                cve.summary,
                style = MaterialTheme.typography.bodySmall,
                maxLines = 5,
                overflow = TextOverflow.Ellipsis,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.8f)
            )
            Spacer(Modifier.height(6.dp))
            Text(
                "Опубліковано: ${cve.published}  •  натисніть для деталей на NVD",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
            )
        }
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp)) {
        Text(
            label,
            modifier = Modifier.width(110.dp),
            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
            style = MaterialTheme.typography.bodyMedium
        )
        Text(value, fontWeight = FontWeight.Medium, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun SectionTitle(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
        modifier = Modifier.padding(top = 6.dp)
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SettingsScreen(vm: ScanViewModel, onBack: () -> Unit) {
    var apiKey by remember { mutableStateOf(vm.settings.nvdApiKey) }
    var years by remember { mutableStateOf(vm.settings.years.toString()) }
    var epss by remember { mutableStateOf(vm.settings.epssEnabled) }
    var active by remember { mutableStateOf(vm.settings.activeChecks) }
    var credAuto by remember { mutableStateOf(vm.settings.credAutoAfterScan) }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = {
                        vm.settings.nvdApiKey = apiKey
                        vm.settings.years = years.toIntOrNull() ?: 6
                        onBack()
                    }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Назад")
                    }
                },
                title = { Text("Налаштування") }
            )
        }
    ) { pad ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Text(
                "API-ключ NVD (необов'язково)",
                fontWeight = FontWeight.SemiBold
            )
            Text(
                "Без ключа база CVE обмежує частоту запитів (5 за 30 с). " +
                    "Безкоштовний ключ на nvd.nist.gov прибирає цю затримку.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.7f)
            )
            OutlinedTextField(
                value = apiKey,
                onValueChange = { apiKey = it },
                label = { Text("NVD API key") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = years,
                onValueChange = { years = it.filter { c -> c.isDigit() }.take(2) },
                label = { Text("Глибина пошуку CVE, років") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            SettingSwitch(
                "Оцінка EPSS (FIRST.org)",
                "Ймовірність, що вразливість почнуть експлуатувати найближчим часом — допомагає вирішити, що латати першим.",
                epss
            ) { epss = it; vm.settings.epssEnabled = it }
            SettingSwitch(
                "Поглиблені перевірки",
                "ONVIF/ISAPI-запит інформації про пристрій і перевірка, чи віддає камера RTSP-потік без пароля. " +
                    "Лише читання, паролі не підбираються.",
                active
            ) { active = it; vm.settings.activeChecks = it }
            SettingSwitch(
                "Перевіряти паролі після сканування",
                "Одразу після сканування пробувати заводські паролі (admin/admin тощо) на знайдених пристроях. " +
                    "Реальний вхід — лише у власній мережі. Вимкнено — запускається вручну кнопкою.",
                credAuto
            ) { credAuto = it; vm.settings.credAutoAfterScan = it }
            Button(
                onClick = {
                    vm.settings.nvdApiKey = apiKey
                    vm.settings.years = years.toIntOrNull() ?: 6
                    onBack()
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Зберегти") }

            Spacer(Modifier.height(8.dp))
            Text(
                "NetGuard призначений для аудиту власних мереж та пристроїв, " +
                    "які ви маєте право перевіряти.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.6f)
            )
        }
    }
}

@Composable
private fun SettingSwitch(title: String, hint: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, fontWeight = FontWeight.SemiBold)
            Text(
                hint,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.7f)
            )
        }
        Spacer(Modifier.width(12.dp))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}
