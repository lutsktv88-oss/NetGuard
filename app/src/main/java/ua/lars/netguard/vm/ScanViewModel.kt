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
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import ua.lars.netguard.audit.CredentialAuditor
import ua.lars.netguard.audit.SecurityAuditor
import ua.lars.netguard.cve.CveMatcher
import ua.lars.netguard.cve.NvdClient
import ua.lars.netguard.cve.NvdQuery
import ua.lars.netguard.cve.NvdRecord
import ua.lars.netguard.cve.VendorProfile
import ua.lars.netguard.cve.VendorProfiles
import ua.lars.netguard.data.CveVerdict
import ua.lars.netguard.data.DeviceType
import ua.lars.netguard.data.ScanPhase
import ua.lars.netguard.data.ScanUiState
import ua.lars.netguard.data.ScannedDevice
import ua.lars.netguard.data.SettingsStore
import ua.lars.netguard.fingerprint.DeviceInfo
import ua.lars.netguard.fingerprint.DeviceInfoProbe
import ua.lars.netguard.fingerprint.Fingerprinter
import ua.lars.netguard.fingerprint.HttpProbe
import ua.lars.netguard.fingerprint.ProbeData
import ua.lars.netguard.fingerprint.RtspProbe
import ua.lars.netguard.scan.NetworkEnv
import ua.lars.netguard.scan.NetworkTools
import ua.lars.netguard.scan.PortScanner
import ua.lars.netguard.scan.SnmpProbe
import ua.lars.netguard.scan.SsdpProbe
import ua.lars.netguard.scan.TargetParser
import ua.lars.netguard.scan.UpnpInfo
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicInteger

class ScanViewModel(app: Application) : AndroidViewModel(app) {

    val settings = SettingsStore(app)
    private val nvd = NvdClient { settings.nvdApiKey.ifBlank { null } }

    private val _state = MutableStateFlow(ScanUiState())
    val state: StateFlow<ScanUiState> = _state.asStateFlow()

    private var scanJob: Job? = null
    private var env: NetworkEnv? = null

    /** Завантажені з NVD записи за id профілю — для миттєвої перезвірки після ручного уточнення. */
    private val records = HashMap<String, List<NvdRecord>>()
    private val recordsMutex = Mutex()

    private val httpPorts = setOf(80, 81, 88, 2000, 5000, 8000, 8008, 8080, 8081, 8089, 8888, 9000)
    private val httpsPorts = setOf(443, 8443, 8729)

    private companion object {
        val CRED_PORTS = setOf(80, 81, 88, 443, 554, 2020, 8000, 8080, 8081, 8443)
    }

    init {
        refreshNetwork(resetTarget = false)
    }

    // ---------------- Ціль ----------------

    /** Перечитує поточну мережу; якщо поле цілі порожнє (або просили) — підставляє вашу підмережу. */
    fun refreshNetwork(resetTarget: Boolean) {
        val e = NetworkTools.currentNetwork(getApplication())
        env = e
        val cur = _state.value
        val target = when {
            resetTarget -> TargetParser.defaultFor(e)
            cur.targetInput.isNotBlank() -> cur.targetInput
            else -> TargetParser.defaultFor(e).ifBlank { settings.lastTarget }
        }
        val (count, err) = if (target.isBlank()) 0 to null else TargetParser.preview(target)
        _state.value = cur.copy(
            subnet = e?.subnetCidr,
            gatewayIp = e?.gatewayIp,
            localIp = e?.localIp,
            targetInput = target,
            targetHostCount = count,
            targetError = err
        )
    }

    fun onTargetChange(text: String) {
        val (count, err) = if (text.isBlank()) 0 to null else TargetParser.preview(text)
        _state.value = _state.value.copy(targetInput = text, targetHostCount = count, targetError = err)
    }

    // ---------------- Сканування ----------------

    fun startScan() {
        if (_state.value.isScanning) return
        refreshNetwork(resetTarget = false)
        val parsed = TargetParser.parse(_state.value.targetInput)
        if (parsed.error != null) {
            _state.value = _state.value.copy(targetError = parsed.error, message = parsed.error)
            return
        }
        settings.lastTarget = _state.value.targetInput
        scanJob = viewModelScope.launch { runScan(parsed.hosts) }
    }

    fun stopScan() {
        scanJob?.cancel()
        _state.value = _state.value.copy(
            isScanning = false,
            phase = ScanPhase.Idle,
            message = "Сканування зупинено"
        )
    }

    private suspend fun runScan(hosts: List<String>) {
        val app = getApplication<Application>()
        val e = env
        val gateway = e?.gatewayIp
        val target = _state.value.targetInput.trim()

        _state.value = _state.value.copy(
            phase = ScanPhase.Discovering(0, hosts.size),
            isScanning = true,
            devices = emptyList(),
            message = null,
            scannedTarget = target,
            finishedAt = null
        )

        val portLimiter = Semaphore(settings.maxParallelism)
        val timeout = settings.portTimeoutMs

        // --- Фаза 1: живі хости
        val checked = AtomicInteger(0)
        val aliveIps = coroutineScope {
            hosts.map { ip ->
                async(Dispatchers.IO) {
                    val alive = PortScanner.isAlive(ip, timeout, portLimiter)
                    val done = checked.incrementAndGet()
                    if (done % 8 == 0 || done == hosts.size) {
                        _state.value = _state.value.copy(phase = ScanPhase.Discovering(done, hosts.size))
                    }
                    if (alive) ip else null
                }
            }.awaitAll().filterNotNull()
        }

        if (aliveIps.isEmpty()) {
            _state.value = _state.value.copy(
                isScanning = false,
                phase = ScanPhase.Done,
                message = "Активних пристроїв не знайдено в «$target»"
            )
            return
        }

        // --- UPnP/SSDP (працює лише в локальному сегменті)
        val ssdpMap: Map<String, UpnpInfo> = runCatching { SsdpProbe.discover(app) }.getOrDefault(emptyMap())

        // --- Фаза 2: порти + фінгерпринт + аудит конфігурації
        val hostLimiter = Semaphore(8)
        val fpDone = AtomicInteger(0)
        val devices = java.util.Collections.synchronizedList(ArrayList<ScannedDevice>())

        coroutineScope {
            aliveIps.map { ip ->
                async(Dispatchers.IO) {
                    hostLimiter.withPermit {
                        val device = fingerprintHost(ip, gateway, portLimiter, timeout, ssdpMap[ip])
                        devices.add(device)
                        publishDevices(devices, ScanPhase.Fingerprinting(fpDone.incrementAndGet(), aliveIps.size))
                    }
                }
            }.awaitAll()
        }

        // --- Фаза 3: CVE з реальною звіркою моделі/прошивки
        val profiles = LinkedHashMap<String, VendorProfile>()
        synchronized(devices) {
            devices.forEach { d -> VendorProfiles.forDevice(d.vendor, d.type)?.let { profiles[it.id] = it } }
        }
        var pDone = 0
        _state.value = _state.value.copy(phase = ScanPhase.CheckingCve(0, profiles.size))
        for (profile in profiles.values) {
            setLoading(devices, profile.id, true)
            publishDevices(devices, ScanPhase.CheckingCve(pDone, profiles.size))
            val res = loadRecords(profile)
            synchronized(devices) {
                for (i in devices.indices) {
                    if (devices[i].cveKeyword == profile.id) devices[i] = applyMatch(devices[i], profile, res)
                }
            }
            pDone++
            publishDevices(devices, ScanPhase.CheckingCve(pDone, profiles.size))
        }

        // --- Фаза 4: EPSS (ймовірність експлуатації)
        if (settings.epssEnabled) {
            publishDevices(devices, ScanPhase.Enriching)
            enrichEpss(devices)
        }

        publishDevices(devices, ScanPhase.Done)
        val confirmed = devices.sumOf { it.confirmedCount }
        val findings = devices.sumOf { it.findings.size }
        _state.value = _state.value.copy(
            isScanning = false,
            finishedAt = System.currentTimeMillis(),
            message = "Готово: ${devices.size} пристроїв, підтверджених CVE: $confirmed, проблем конфігурації: $findings"
        )

        // --- Опційна фаза 5: перевірка заводських паролів (лише якщо ввімкнено автозапуск)
        if (settings.credAutoAfterScan) credentialPhase(_state.value.devices.map { it.ip })
    }

    // ---------------- Перевірка заводських паролів ----------------

    /** Чи є в пристрою сервіс, який можна перевірити на заводський пароль. */
    private fun hasCredSurface(d: ScannedDevice): Boolean =
        d.openPorts.any { it.port in CRED_PORTS }

    /** Ручний запуск для всіх пристроїв. */
    fun runCredentialCheck() {
        if (_state.value.isScanning) return
        scanJob = viewModelScope.launch { credentialPhase(_state.value.devices.map { it.ip }) }
    }

    /** Ручний запуск для одного пристрою (з екрана деталей). */
    fun runCredentialCheckFor(ip: String) {
        if (_state.value.isScanning) return
        scanJob = viewModelScope.launch { credentialPhase(listOf(ip)) }
    }

    private suspend fun credentialPhase(ips: List<String>) {
        val targets = _state.value.devices.filter { it.ip in ips && hasCredSurface(it) }
        if (targets.isEmpty()) {
            _state.value = _state.value.copy(message = "Немає пристроїв із веб- або RTSP-входом для перевірки")
            return
        }
        val total = targets.size
        var done = 0
        _state.value = _state.value.copy(isScanning = true, phase = ScanPhase.CredCheck(0, total), message = null)
        for (t in targets) {
            curr(t.ip)?.let { replaceDevice(it.copy(credScanning = true)) }
            val found = runCatching {
                CredentialAuditor.check(t.vendor, t.type, t.ip, t.openPorts)
            }.getOrDefault(emptyList())
            curr(t.ip)?.let { replaceDevice(it.copy(weakCreds = found, credScanDone = true, credScanning = false)) }
            done++
            _state.value = _state.value.copy(phase = ScanPhase.CredCheck(done, total))
        }
        val n = _state.value.devices.sumOf { it.weakCreds.size }
        _state.value = _state.value.copy(
            isScanning = false,
            phase = ScanPhase.Done,
            finishedAt = System.currentTimeMillis(),
            message = if (n > 0) "Увага: пристроїв із заводським паролем — ${_state.value.devices.count { it.weakCreds.isNotEmpty() }}"
            else "Заводських паролів не виявлено ($total перевірено)"
        )
    }

    private fun curr(ip: String): ScannedDevice? = _state.value.devices.firstOrNull { it.ip == ip }

    private suspend fun loadRecords(profile: VendorProfile): NvdClient.Result {
        recordsMutex.withLock { records[profile.id] }?.let { return NvdClient.Result.Ok(it) }
        val all = LinkedHashMap<String, NvdRecord>()
        var lastError: String? = null
        for (q in profile.queries) {
            when (val r = nvd.fetch(q, settings.years)) {
                is NvdClient.Result.Ok -> r.records.forEach { all[it.id] = it }
                is NvdClient.Result.Error -> lastError = r.message
            }
        }
        if (all.isEmpty() && profile.fallbackKeyword != null) {
            when (val r = nvd.fetch(NvdQuery.Keyword(profile.fallbackKeyword), settings.years)) {
                is NvdClient.Result.Ok -> r.records.forEach { all[it.id] = it }
                is NvdClient.Result.Error -> lastError = r.message
            }
        }
        if (all.isEmpty() && lastError != null) return NvdClient.Result.Error(lastError)
        val list = all.values.toList()
        recordsMutex.withLock { records[profile.id] = list }
        return NvdClient.Result.Ok(list)
    }

    private fun applyMatch(d: ScannedDevice, profile: VendorProfile, res: NvdClient.Result): ScannedDevice =
        when (res) {
            is NvdClient.Result.Error -> d.copy(cveLoading = false, cveError = res.message)
            is NvdClient.Result.Ok -> {
                val facts = CveMatcher.DeviceFacts(
                    model = d.model,
                    firmware = d.firmware,
                    openPorts = d.openPorts.map { it.port }.toSet(),
                    snmpOpen = d.snmpOpen,
                    upnp = d.upnp
                )
                val out = CveMatcher.evaluate(res.records, profile, facts)
                d.copy(
                    cves = out.relevant,
                    dismissedCves = out.dismissed,
                    otherProductsSkipped = out.otherProducts,
                    cveLoading = false,
                    cveError = null
                )
            }
        }

    private suspend fun enrichEpss(devices: MutableList<ScannedDevice>) {
        val ids = synchronized(devices) { devices.flatMap { d -> d.cves.map { it.id } }.distinct() }
        if (ids.isEmpty()) return
        val map = runCatching { nvd.epss(ids) }.getOrDefault(emptyMap())
        if (map.isEmpty()) return
        synchronized(devices) {
            for (i in devices.indices) {
                val d = devices[i]
                devices[i] = d.copy(cves = d.cves.map { c ->
                    map[c.id]?.let { c.copy(epss = it.score, epssPercentile = it.percentile) } ?: c
                }.sortedByDescending { it.priority })
            }
        }
    }

    // ---------------- Ручне уточнення моделі/прошивки ----------------

    /**
     * Користувач вказав модель/прошивку вручну (напр. з наклейки чи веб-інтерфейсу) —
     * перезвіряємо CVE саме під неї. Записи NVD вже в кеші, тож це майже миттєво.
     */
    fun applyOverride(ip: String, vendor: String, model: String, firmware: String) {
        val cur = _state.value.devices.firstOrNull { it.ip == ip } ?: return
        val updated = cur.copy(
            vendor = vendor.trim().ifBlank { cur.vendor },
            model = model.trim().ifBlank { null },
            firmware = firmware.trim().ifBlank { null },
            manualOverride = true,
            cveLoading = true,
            cveError = null
        )
        val profile = VendorProfiles.forDevice(updated.vendor, updated.type)
        replaceDevice(updated.copy(cveKeyword = profile?.id, cveLoading = profile != null))
        if (profile == null) return
        viewModelScope.launch {
            val res = loadRecords(profile)
            val latest = _state.value.devices.firstOrNull { it.ip == ip } ?: return@launch
            var d = applyMatch(latest, profile, res)
            if (settings.epssEnabled && d.cves.isNotEmpty()) {
                val m = runCatching { nvd.epss(d.cves.map { it.id }) }.getOrDefault(emptyMap())
                d = d.copy(cves = d.cves.map { c ->
                    m[c.id]?.let { c.copy(epss = it.score, epssPercentile = it.percentile) } ?: c
                }.sortedByDescending { it.priority })
            }
            replaceDevice(d)
        }
    }

    private fun replaceDevice(d: ScannedDevice) {
        val list = _state.value.devices.map { if (it.ip == d.ip) d else it }
        _state.value = _state.value.copy(devices = sortDevices(list))
    }

    // ---------------- Один хост ----------------

    private suspend fun fingerprintHost(
        ip: String,
        gatewayIp: String?,
        portLimiter: Semaphore,
        timeout: Int,
        upnp: UpnpInfo?
    ): ScannedDevice {
        val ports = PortScanner.scanHost(ip, timeoutMs = timeout, limiter = portLimiter)
        val portSet = ports.map { it.port }.toSet()

        val banners = ports.filter { it.port in httpPorts || it.port in httpsPorts }
            .mapNotNull { p -> HttpProbe.probe(ip, p.port, https = p.port in httpsPorts) }

        val rtsp = if (554 in portSet) RtspProbe.serverHeader(ip) else null
        val snmp = SnmpProbe.query(ip)

        val hostname = withTimeoutOrNull(900) {
            withContext(Dispatchers.IO) {
                runCatching { InetAddress.getByName(ip).canonicalHostName.takeIf { it != ip } }.getOrNull()
            }
        }

        val isGateway = ip == gatewayIp
        var fp = Fingerprinter.identify(ProbeData(ports, banners, rtsp, hostname, upnp, snmp), isGateway)

        // Точні дані з API самого пристрою (ONVIF / Hikvision ISAPI) — лише читання, без пароля
        var info: DeviceInfo? = null
        var openStream: String? = null
        if (settings.activeChecks) {
            val webPorts = ports.map { it.port }.filter { it in httpPorts || it == 2020 }
            val cameraLike = fp.type == DeviceType.CAMERA || 554 in portSet || 37777 in portSet ||
                34567 in portSet || 2020 in portSet
            if (fp.vendor == "Hikvision") {
                for (p in webPorts) { info = DeviceInfoProbe.hikvision(ip, p); if (info != null) break }
            }
            if (info == null && cameraLike) {
                for (p in webPorts) { info = DeviceInfoProbe.onvif(ip, p); if (info != null) break }
            }
            if (info != null) {
                fp = Fingerprinter.identify(ProbeData(ports, banners, rtsp, hostname, upnp, snmp, info), isGateway)
            }
            if (554 in portSet) openStream = RtspProbe.findOpenStream(ip)
        }

        var type = fp.type
        if (info?.source == "ONVIF" && (type == DeviceType.UNKNOWN || type == DeviceType.SERVER || type == DeviceType.IOT)) {
            type = DeviceType.CAMERA
        }
        val vendor = fp.vendor ?: info?.manufacturer
        val model = info?.model ?: fp.model
        val firmware = info?.firmware ?: fp.firmware

        val findings = SecurityAuditor.audit(
            SecurityAuditor.Input(
                type = type,
                vendor = vendor,
                isGateway = isGateway,
                ports = portSet,
                banners = banners,
                snmpPublic = snmp?.sysDescr != null,
                upnpPresent = upnp != null,
                openRtspPath = openStream,
                deviceInfo = info
            )
        )

        val profile = VendorProfiles.forDevice(vendor, type)
        return ScannedDevice(
            ip = ip,
            hostname = hostname,
            type = type,
            vendor = vendor,
            model = model,
            firmware = firmware,
            openPorts = ports,
            evidence = fp.evidence,
            findings = findings,
            cveKeyword = profile?.id,
            isGateway = isGateway,
            snmpOpen = snmp != null,
            upnp = upnp != null
        )
    }

    private fun setLoading(devices: MutableList<ScannedDevice>, id: String, loading: Boolean) {
        synchronized(devices) {
            for (i in devices.indices) {
                if (devices[i].cveKeyword == id) devices[i] = devices[i].copy(cveLoading = loading)
            }
        }
    }

    private fun publishDevices(devices: List<ScannedDevice>, phase: ScanPhase) {
        val snapshot = synchronized(devices) { ArrayList(devices) }
        _state.value = _state.value.copy(devices = sortDevices(snapshot), phase = phase)
    }

    private fun sortDevices(list: List<ScannedDevice>): List<ScannedDevice> =
        list.sortedWith(
            compareByDescending<ScannedDevice> { it.risk.ordinal }
                .thenBy { it.score }
                .thenBy { ipSortKey(it.ip) }
        )

    private fun ipSortKey(ip: String): Long =
        ip.split(".").fold(0L) { acc, s -> acc * 256 + (s.toLongOrNull() ?: 0) }

    /** Кількість CVE за вердиктом по всій мережі (для зведення). */
    fun verdictTotals(): Map<CveVerdict, Int> =
        CveVerdict.values().associateWith { v -> _state.value.devices.sumOf { d -> d.cves.count { it.verdict == v } } }
}
