package ua.lars.netguard.vm

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import ua.lars.netguard.cve.NvdClient
import ua.lars.netguard.data.Cve
import ua.lars.netguard.data.ScanPhase
import ua.lars.netguard.data.ScanUiState
import ua.lars.netguard.data.ScannedDevice
import ua.lars.netguard.data.SettingsStore
import ua.lars.netguard.fingerprint.Fingerprinter
import ua.lars.netguard.fingerprint.HttpProbe
import ua.lars.netguard.fingerprint.ProbeData
import ua.lars.netguard.fingerprint.RtspProbe
import ua.lars.netguard.scan.NetworkTools
import ua.lars.netguard.scan.PortScanner
import ua.lars.netguard.scan.SnmpProbe
import ua.lars.netguard.scan.SsdpProbe
import ua.lars.netguard.scan.UpnpInfo
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicInteger

class ScanViewModel(app: Application) : AndroidViewModel(app) {

    val settings = SettingsStore(app)
    private val nvd = NvdClient { settings.nvdApiKey.ifBlank { null } }

    private val _state = MutableStateFlow(ScanUiState())
    val state: StateFlow<ScanUiState> = _state.asStateFlow()

    private var scanJob: Job? = null

    private val httpPorts = setOf(80, 81, 88, 2000, 5000, 8000, 8080, 8081, 8089, 9000)
    private val httpsPorts = setOf(443, 8443, 8729)

    fun startScan() {
        if (_state.value.isScanning) return
        scanJob = viewModelScope.launch {
            runScan()
        }
    }

    fun stopScan() {
        scanJob?.cancel()
        _state.value = _state.value.copy(
            isScanning = false,
            phase = ScanPhase.Idle,
            message = "Сканування зупинено"
        )
    }

    private suspend fun runScan() {
        val app = getApplication<Application>()
        val env = NetworkTools.currentNetwork(app)
        if (env == null) {
            _state.value = _state.value.copy(
                isScanning = false,
                message = "Не вдалося визначити мережу. Під'єднайтесь до Wi-Fi."
            )
            return
        }

        _state.value = ScanUiState(
            phase = ScanPhase.Discovering(0, env.hosts.size),
            isScanning = true,
            subnet = env.subnetCidr,
            gatewayIp = env.gatewayIp,
            localIp = env.localIp,
            devices = emptyList(),
            message = null
        )

        val portLimiter = Semaphore(settings.maxParallelism)
        val timeout = settings.portTimeoutMs

        // --- Фаза 1: виявлення живих хостів ---
        val checked = AtomicInteger(0)
        val aliveIps = coroutineScope {
            env.hosts.map { ip ->
                async(Dispatchers.IO) {
                    val alive = PortScanner.isAlive(ip, timeout, portLimiter)
                    val done = checked.incrementAndGet()
                    if (done % 8 == 0 || done == env.hosts.size) {
                        _state.value = _state.value.copy(
                            phase = ScanPhase.Discovering(done, env.hosts.size)
                        )
                    }
                    if (alive) ip else null
                }
            }.awaitAll().filterNotNull()
        }

        if (aliveIps.isEmpty()) {
            _state.value = _state.value.copy(
                isScanning = false,
                phase = ScanPhase.Done,
                message = "Активних пристроїв не знайдено"
            )
            return
        }

        // --- UPnP/SSDP-опитування всієї мережі (одноразово) ---
        val ssdpMap: Map<String, UpnpInfo> = runCatching {
            SsdpProbe.discover(app)
        }.getOrDefault(emptyMap())

        // --- Фаза 2: сканування портів + фінгерпринт ---
        val hostLimiter = Semaphore(8)
        val fpDone = AtomicInteger(0)
        val devices = java.util.Collections.synchronizedList(ArrayList<ScannedDevice>())

        coroutineScope {
            aliveIps.map { ip ->
                async(Dispatchers.IO) {
                    hostLimiter.withPermit {
                        val device = fingerprintHost(ip, env.gatewayIp, portLimiter, timeout, ssdpMap[ip])
                        devices.add(device)
                        val done = fpDone.incrementAndGet()
                        publishDevices(devices, ScanPhase.Fingerprinting(done, aliveIps.size))
                    }
                }
            }.awaitAll()
        }

        // --- Фаза 3: перевірка CVE ---
        val keywords = devices.mapNotNull { it.cveKeyword }.distinct()
        _state.value = _state.value.copy(phase = ScanPhase.CheckingCve(0, keywords.size))

        var kDone = 0
        for (kw in keywords) {
            // позначаємо пристрої цього типу як «завантаження»
            markCveLoading(devices, kw, true)
            publishDevices(devices, ScanPhase.CheckingCve(kDone, keywords.size))

            val result = nvd.lookup(kw, years = settings.years)
            synchronized(devices) {
                for (i in devices.indices) {
                    if (devices[i].cveKeyword == kw) {
                        devices[i] = when (result) {
                            is NvdClient.Result.Ok ->
                                devices[i].copy(cves = result.cves, cveLoading = false, cveError = null)
                            is NvdClient.Result.Error ->
                                devices[i].copy(cveLoading = false, cveError = result.message)
                        }
                    }
                }
            }
            kDone++
            publishDevices(devices, ScanPhase.CheckingCve(kDone, keywords.size))
        }

        publishDevices(devices, ScanPhase.Done)
        _state.value = _state.value.copy(
            isScanning = false,
            message = "Готово: ${devices.size} пристроїв"
        )
    }

    private suspend fun fingerprintHost(
        ip: String,
        gatewayIp: String?,
        portLimiter: Semaphore,
        timeout: Int,
        upnp: UpnpInfo?
    ): ScannedDevice {
        val ports = PortScanner.scanHost(ip, timeoutMs = timeout, limiter = portLimiter)

        val banners = ports.filter { it.port in httpPorts || it.port in httpsPorts }
            .mapNotNull { p ->
                HttpProbe.probe(ip, p.port, https = p.port in httpsPorts)
            }

        val rtsp = if (ports.any { it.port == 554 }) RtspProbe.serverHeader(ip) else null

        // SNMP (порт 161) — точна модель/прошивка для свічів, роутерів, принтерів
        val snmp = SnmpProbe.query(ip)

        val hostname = withTimeoutOrNull(900) {
            withContext(Dispatchers.IO) {
                runCatching {
                    InetAddress.getByName(ip).canonicalHostName.takeIf { it != ip }
                }.getOrNull()
            }
        }

        val isGateway = ip == gatewayIp
        val probe = ProbeData(ports, banners, rtsp, hostname, upnp, snmp)
        val fp = Fingerprinter.identify(probe, isGateway)

        return ScannedDevice(
            ip = ip,
            hostname = hostname,
            type = fp.type,
            vendor = fp.vendor,
            model = fp.model,
            firmware = fp.firmware,
            openPorts = ports,
            evidence = fp.evidence,
            cveKeyword = fp.cveKeyword,
            isGateway = isGateway
        )
    }

    private fun markCveLoading(devices: MutableList<ScannedDevice>, kw: String, loading: Boolean) {
        synchronized(devices) {
            for (i in devices.indices) {
                if (devices[i].cveKeyword == kw) devices[i] = devices[i].copy(cveLoading = loading)
            }
        }
    }

    private fun publishDevices(devices: List<ScannedDevice>, phase: ScanPhase) {
        val snapshot = synchronized(devices) { ArrayList(devices) }
        val sorted = snapshot.sortedWith(
            compareByDescending<ScannedDevice> { it.risk.ordinal }
                .thenBy { ipSortKey(it.ip) }
        )
        _state.value = _state.value.copy(devices = sorted, phase = phase)
    }

    private fun ipSortKey(ip: String): Long =
        ip.split(".").fold(0L) { acc, s -> acc * 256 + (s.toLongOrNull() ?: 0) }
}
