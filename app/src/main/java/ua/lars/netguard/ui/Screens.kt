package ua.lars.netguard.ui

import androidx.compose.foundation.clickable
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
import ua.lars.netguard.vm.ScanViewModel

@Composable
fun AppRoot() {
    val vm: ScanViewModel = viewModel()
    val state by vm.state.collectAsState()
    // Маршрут: "scan" | "settings" | "detail:<ip>"
    var route by rememberSaveable { mutableStateOf("scan") }

    val scanScreen: @Composable () -> Unit = {
        ScanScreen(
            state = state,
            onStart = vm::startScan,
            onStop = vm::stopScan,
            onSettings = { route = "settings" },
            onDevice = { route = "detail:${it.ip}" }
        )
    }

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        when {
            route == "settings" -> SettingsScreen(vm) { route = "scan" }
            route.startsWith("detail:") -> {
                val ip = route.removePrefix("detail:")
                val device = state.devices.firstOrNull { it.ip == ip }
                if (device != null) DeviceDetailScreen(device) { route = "scan" } else scanScreen()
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
    onDevice: (ScannedDevice) -> Unit
) {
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
            NetworkHeader(state)
            Spacer(Modifier.height(12.dp))
            ScanControls(state, onStart, onStop)
            Spacer(Modifier.height(12.dp))

            if (state.devices.isEmpty() && !state.isScanning) {
                EmptyState(state.message)
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(state.devices, key = { it.ip }) { d ->
                        DeviceCard(d) { onDevice(d) }
                    }
                    item { Spacer(Modifier.height(24.dp)) }
                }
            }
        }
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
                    Text("Сканувати мережу")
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
            d.cveError != null -> RiskPill("?", Color(0xFF64748B))
            d.cves.isNotEmpty() -> RiskPill("${d.cves.size} CVE", riskColor(d.risk))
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
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                message ?: "Натисніть «Сканувати мережу», щоб почати аудит",
                color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.6f)
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DeviceDetailScreen(d: ScannedDevice, onBack: () -> Unit) {
    val uri = LocalUriHandler.current
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Назад")
                    }
                },
                title = { Text(d.title, maxLines = 1, overflow = TextOverflow.Ellipsis) }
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
                        DetailRow("IP", d.ip)
                        d.hostname?.let { DetailRow("Ім'я хоста", it) }
                        DetailRow("Тип", d.type.uaLabel)
                        d.vendor?.let { DetailRow("Вендор", it) }
                        d.model?.let { DetailRow("Модель", it) }
                        DetailRow("Прошивка", d.firmware ?: "невідомо")
                        DetailRow("Ризик", riskLabel(d.risk))
                    }
                }
            }
            item {
                SectionTitle("Відкриті порти (${d.openPorts.size})")
            }
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(Modifier.padding(16.dp)) {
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
                        Column(Modifier.padding(16.dp)) {
                            d.evidence.forEach {
                                Text("• $it", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            }
            item {
                SectionTitle("Вразливості")
            }
            when {
                d.cveLoading -> item { Text("Завантаження CVE…") }
                d.cveError != null -> item {
                    Text(d.cveError!!, color = severityColor("HIGH"))
                }
                d.cveKeyword == null -> item {
                    Text(
                        "Модель/вендор не визначені — автоматичний пошук CVE неможливий. " +
                            "Перевірте пристрій вручну за відкритими портами.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.7f)
                    )
                }
                d.cves.isEmpty() -> item {
                    Text("Відомих CVE за обраний період не знайдено.")
                }
                else -> items(d.cves, key = { it.id }) { cve ->
                    CveCard(cve) { uri.openUri(cve.url) }
                }
            }
            item { Spacer(Modifier.height(24.dp)) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun CveCard(cve: Cve, onOpen: () -> Unit) {
    Card(
        onClick = onOpen,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(14.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(cve.id, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                RiskPill(
                    cve.cvss?.let { "%.1f".format(it) } ?: cve.severity,
                    severityColor(cve.severity)
                )
            }
            Spacer(Modifier.height(4.dp))
            Text(
                cve.summary,
                style = MaterialTheme.typography.bodySmall,
                maxLines = 5,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(6.dp))
            Text(
                "Опубліковано: ${cve.published}  •  натисніть, щоб відкрити деталі",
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
            modifier = Modifier.width(120.dp),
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
