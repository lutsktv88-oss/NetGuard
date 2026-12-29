package ua.lars.netguard.vm

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.wifi.WifiManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import ua.lars.netguard.data.DeviceGuess
import ua.lars.netguard.data.DeviceType
import ua.lars.netguard.data.NetDevice
import ua.lars.netguard.data.NetFacts
import ua.lars.netguard.data.SeekEvent
import ua.lars.netguard.data.SeenBy
import ua.lars.netguard.data.SettingsStore
import ua.lars.netguard.data.TvSeek
import ua.lars.netguard.scan.LanListener
import ua.lars.netguard.scan.NetworkEnv
import ua.lars.netguard.scan.NetworkTools
import ua.lars.netguard.scan.Presence
import ua.lars.netguard.scan.SsdpProbe
import ua.lars.netguard.scan.UpnpInfo
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

data class InventoryState(
    val subnet: String? = null,
    val isScanning: Boolean = false,
    val stopping: Boolean = false,
    val isWatching: Boolean = false,
    val step: String = "",
    val progress: Float = 0f,
    val devices: List<NetDevice> = emptyList(),
    val seeks: List<SeekEvent> = emptyList(),
    val message: String? = null,
    val finishedAt: Long? = null
)

/** «Хто в мережі»: перелік усіх пристроїв Wi-Fi і стеження, хто шукає телевізор. */
class InventoryViewModel(app: Application) : AndroidViewModel(app) {

    private val settings = SettingsStore(app)
    private val _state = MutableStateFlow(InventoryState())
    val state: StateFlow<InventoryState> = _state.asStateFlow()

    private var scanJob: Job? = null
    private var env: NetworkEnv? = null
    private var listener: LanListener? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    @Volatile private var upnp: Map<String, UpnpInfo> = emptyMap()
    private val probing = ConcurrentHashMap.newKeySet<String>()

    private companion object {
        val PORTS = listOf(22, 80, 139, 443, 445, 554, 631, 8008, 8009, 9100, 62078)
        const val SAME_SEEK_MS = 60_000L
        const val MAX_EVENTS = 200
    }

    // ---------------- Список пристроїв ----------------

    fun startScan() {
        if (_state.value.isScanning) return
        val wifi = NetworkTools.wifiNetwork(getApplication())
        if (wifi == null) {
            _state.update { it.copy(message = "Телефон не підключений до Wi-Fi. Під'єднайтесь до офісної мережі й повторіть.") }
            return
        }
        val (network, e) = wifi
        useNetwork(e)
        val cm = getApplication<Application>().getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        _state.update { it.copy(isScanning = true, devices = emptyList(), message = null, finishedAt = null, subnet = e.subnetCidr) }
        scanJob = viewModelScope.launch {
            // Щоб запити йшли саме у Wi-Fi, а не у VPN чи мобільний інтернет
            cm.bindProcessToNetwork(network)
            try {
                scan(e)
            } finally {
                cm.bindProcessToNetwork(null)
                _state.update { it.copy(isScanning = false, stopping = false) }
                releaseIfIdle()
            }
        }
    }

    fun stopScan() {
        if (scanJob?.isActive != true) return
        _state.update { it.copy(stopping = true, message = "Перевірку зупинено, список неповний") }
        scanJob?.cancel()
    }

    private suspend fun scan(e: NetworkEnv) = coroutineScope {
        val app = getApplication<Application>()
        val hosts = NetworkTools.lanHosts(e)
        val upnpJob = async { runCatching { SsdpProbe.discover(app) }.getOrDefault(emptyMap()) }
        val askJob = launch(Dispatchers.IO) {
            repeat(4) { listener?.askEveryone(); delay(2500) }
        }

        // 1) хто взагалі є за адресами
        val limiter = Semaphore(56)
        val done = AtomicInteger(0)
        val found = ConcurrentHashMap<String, SeenBy>()
        hosts.filter { it != e.localIp }.map { ip ->
            async(Dispatchers.IO) {
                limiter.withPermit { Presence.check(ip, keepGoing = { isActive }) }?.let { found[ip] = it }
                val n = done.incrementAndGet()
                if (n % 4 == 0) step("Шукаю пристрої… $n/${hosts.size}", 0.7f * n / hosts.size)
            }
        }.awaitAll()
        askJob.join()
        upnp = upnpJob.await()

        // Деякі роутери відповідають на ARP за всі адреси — тоді «мовчазні» нічого не доводять
        val silent = found.filterValues { it == SeenBy.SILENT }.keys
        val fakeSilent = silent.size > 30 && silent.size > hosts.size / 2
        if (fakeSilent) silent.forEach { found.remove(it) }

        // 2) хто сам себе оголосив
        val inLan = hosts.toHashSet()
        ((listener?.announced?.keys?.toSet() ?: emptySet()) + upnp.keys + _state.value.seeks.map { it.ip })
            .filter { it in inLan && it != e.localIp }
            .forEach { found.putIfAbsent(it, SeenBy.ANNOUNCED) }

        // 3) що це за пристрої
        val total = found.size.coerceAtLeast(1)
        val named = AtomicInteger(0)
        val few = Semaphore(12)
        found.map { (ip, seen) ->
            async {
                few.withPermit { put(identify(ip, seen, e)) }
                val n = named.incrementAndGet()
                step("Визначаю пристрої… $n/$total", 0.7f + 0.3f * n / total)
            }
        }.awaitAll()
        put(NetDevice(e.localIp, name = "Цей телефон", type = DeviceType.PHONE,
            seenBy = SeenBy.ANNOUNCED, isSelf = true, known = true))

        val n = _state.value.devices.size
        val notes = ArrayList<String>()
        if (n <= 2) notes.add("Майже нікого не видно. Можливо, у Wi-Fi увімкнена ізоляція клієнтів — тоді повний список є лише в роутері.")
        if (fakeSilent) notes.add("Роутер відповідає за всі адреси, тому пристрої, що мовчать, не показано.")
        if (e.prefixLength < NetworkTools.WIDEST_LAN) notes.add("Мережа велика (/${e.prefixLength}), перевірено лише частину поруч із вашою адресою.")
        _state.update { it.copy(message = notes.joinToString(" ").ifBlank { null }, finishedAt = System.currentTimeMillis()) }
    }

    private suspend fun identify(ip: String, seen: SeenBy, e: NetworkEnv): NetDevice = withContext(Dispatchers.IO) {
        coroutineScope {
            val router = async { e.gatewayIp?.let { Presence.nameFromRouter(ip, it) } }
            val own = async { Presence.nameFromMdns(ip) }
            val nb = async { Presence.netbios(ip) }
            val ports = if (seen == SeenBy.SILENT) emptySet()
            else PORTS.map { p -> async { Presence.openPorts(ip, listOf(p), 600) } }.awaitAll().flatten().toSet()
            val a = listener?.announced?.get(ip)
            val u = upnp[ip]
            val (nbName, mac) = nb.await()
            val seeks = seeksOf(ip)
            val g = DeviceGuess.guess(
                NetFacts(
                    names = (a?.names.orEmpty().toList() + listOfNotNull(own.await(), nbName, router.await())).distinctBy { it.lowercase() },
                    services = a?.services.orEmpty(),
                    txt = a?.txt.orEmpty(),
                    ports = ports,
                    upnpVendor = u?.manufacturer,
                    upnpModel = u?.modelName,
                    upnpType = u?.deviceType,
                    upnpName = u?.friendlyName,
                    seeks = seeks,
                    isGateway = ip == e.gatewayIp
                )
            )
            NetDevice(ip, g.name, g.type, g.model, mac, seen, g.reasons, seeks, isGateway = ip == e.gatewayIp)
        }
    }

    // ---------------- Хто шукає телевізор ----------------

    fun startWatch() {
        if (_state.value.isWatching) return
        val e = NetworkTools.wifiNetwork(getApplication())?.second
        if (e == null) {
            _state.update { it.copy(message = "Телефон не підключений до Wi-Fi. Під'єднайтесь до мережі, де телевізор.") }
            return
        }
        useNetwork(e)
        if (listener?.canHear != true) {
            _state.update { it.copy(message = "Система не дозволила слухати мережу. Перезапустіть застосунок і спробуйте ще раз.") }
            releaseIfIdle()
            return
        }
        _state.update { it.copy(isWatching = true, message = null, subnet = e.subnetCidr) }
    }

    fun stopWatch() {
        _state.update { it.copy(isWatching = false) }
        releaseIfIdle()
    }

    private fun onSeek(ip: String, seek: TvSeek) {
        val now = System.currentTimeMillis()
        _state.update { s ->
            val i = s.seeks.indexOfFirst { it.ip == ip && it.seek == seek && now - it.lastAt < SAME_SEEK_MS }
            val events = if (i >= 0) {
                val ev = s.seeks[i]
                listOf(ev.copy(lastAt = now, count = ev.count + 1)) + s.seeks.filterIndexed { k, _ -> k != i }
            } else {
                listOf(SeekEvent(ip, seek, now, now)) + s.seeks
            }
            s.copy(
                seeks = events.take(MAX_EVENTS),
                devices = s.devices.map { if (it.ip == ip) it.copy(seeks = it.seeks + seek) else it }
            )
        }
        // Нового пристрою ще немає в списку — одразу дізнаємось, хто це
        val s = _state.value
        val e = env ?: return
        if (!s.isWatching || s.isScanning || s.devices.any { it.ip == ip }) return
        if (ip !in NetworkTools.lanHosts(e) || !probing.add(ip)) return
        viewModelScope.launch {
            try {
                put(identify(ip, SeenBy.ANNOUNCED, e))
            } finally {
                probing.remove(ip)
            }
        }
    }

    private fun seeksOf(ip: String): Set<TvSeek> =
        _state.value.seeks.filter { it.ip == ip }.map { it.seek }.toSet()

    // ---------------- Свої / чужі ----------------

    fun setKnown(ip: String, known: Boolean) = mark(known) { it.ip == ip }

    fun markAllKnown() = mark(true) { true }

    private fun mark(known: Boolean, which: (NetDevice) -> Boolean) {
        val all = _state.value.devices
        val keys = all.filter { !it.isSelf && which(it) }.map { keyOf(it, all) }.toSet()
        settings.knownDevices = if (known) settings.knownDevices + keys else settings.knownDevices - keys
        _state.update { it.copy(devices = withKnown(it.devices)) }
    }

    private fun keyOf(d: NetDevice, all: List<NetDevice>) =
        DeviceGuess.knownKey(env?.subnetCidr.orEmpty(), d, all)

    private fun withKnown(list: List<NetDevice>): List<NetDevice> {
        val saved = settings.knownDevices
        return list.map { it.copy(known = it.isSelf || keyOf(it, list) in saved) }
    }

    private fun put(d: NetDevice) {
        _state.update { s ->
            val list = s.devices.filter { it.ip != d.ip } + d.copy(seeks = d.seeks + s.seeks.filter { it.ip == d.ip }.map { it.seek })
            s.copy(devices = withKnown(list).sortedBy { NetworkTools.ipToLong(it.ip) })
        }
    }

    // ---------------- Ресурси ----------------

    /** Готує прослуховування для цієї мережі. */
    private fun useNetwork(e: NetworkEnv) {
        val changed = env != null && (env?.subnetCidr != e.subnetCidr || env?.localIp != e.localIp)
        if (changed) {
            closeListener()
            _state.update { it.copy(devices = emptyList(), seeks = emptyList(), isWatching = false) }
        }
        env = e
        if (listener == null) {
            val wifi = getApplication<Application>().getSystemService(Context.WIFI_SERVICE) as? WifiManager
            multicastLock = wifi?.createMulticastLock("netguard-inventory")?.apply {
                setReferenceCounted(false)
                runCatching { acquire() }
            }
            listener = runCatching { LanListener(e.interfaceName, e.localIp, ::onSeek) }.getOrNull()
        }
    }

    private fun step(text: String, p: Float) = _state.update { it.copy(step = text, progress = p) }

    private fun releaseIfIdle() {
        val s = _state.value
        if (!s.isScanning && !s.isWatching) closeListener()
    }

    private fun closeListener() {
        listener?.close()
        listener = null
        runCatching { multicastLock?.release() }
        multicastLock = null
    }

    /** Користувач пішов з екрана. */
    fun leave() {
        stopScan()
        stopWatch()
    }

    override fun onCleared() {
        closeListener()
        super.onCleared()
    }
}
