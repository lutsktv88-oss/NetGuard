package ua.lars.netguard.scan

import ua.lars.netguard.data.DeviceGuess
import ua.lars.netguard.data.Mac
import ua.lars.netguard.data.TvSeek
import ua.lars.netguard.data.VendorGuess
import java.io.Closeable
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

/** Що пристрій розповів про себе через mDNS. */
data class Announced(
    val names: Set<String> = emptySet(),
    val services: Set<String> = emptySet(),
    val txt: Map<String, String> = emptyMap(),
    /** Що саме шукав у мережі. */
    val asked: Set<String> = emptySet(),
    val agents: Set<String> = emptySet(),
    val mac: String? = null
) {
    operator fun plus(o: Announced) = Announced(
        names + o.names, services + o.services, txt + o.txt,
        (asked + o.asked).take(60).toSet(), (agents + o.agents).take(8).toSet(), o.mac ?: mac
    )
}

/**
 * Слухає групові розсилки локальної мережі (mDNS і SSDP). Телефон, перш ніж показати кнопку
 * трансляції, розсилає всім «чи є тут телевізор?» — саме ці запити й ловимо.
 * Нічого не перехоплює: ці пакети адресовані всім у мережі. Хто створив — той і закриває.
 */
class LanListener(
    interfaceName: String?,
    private val selfIp: String,
    private val onSeek: (ip: String, seek: TvSeek) -> Unit,
    /** Про пристрій стало відомо щось нове (MAC, модель, ім'я). */
    private val onNews: (ip: String) -> Unit = {},
    /** З'ясувалося, що [v6] — це той самий пристрій, що й [v4]. */
    private val onLink: (v6: String, v4: String) -> Unit = { _, _ -> }
) : Closeable {

    val announced = ConcurrentHashMap<String, Announced>()

    @Volatile private var running = true
    private val nif: NetworkInterface? = interfaceName?.let { runCatching { NetworkInterface.getByName(it) }.getOrNull() }
    private val self: Set<String> = nif?.inetAddresses?.toList().orEmpty().mapNotNull(::plain).toSet() + selfIp
    private val links = ConcurrentHashMap<String, String>()
    private val recent = ArrayDeque<Heard>()
    @Volatile private var probe: ModelProbe? = null
    private val mdnsGroup: InetAddress = InetAddress.getByName("224.0.0.251")
    private val ssdpGroup: InetAddress = InetAddress.getByName("239.255.255.250")

    private val mdns = openGroup(mdnsGroup, 5353)
    private val ssdp = openGroup(ssdpGroup, 1900)
    /** Окремий сокет для запитів: відповіді прийдуть саме на нього, а не до системного mDNS. */
    private val ask: DatagramSocket? = runCatching {
        MulticastSocket().apply { nif?.let { networkInterface = it }; timeToLive = 255; soTimeout = 500 }
    }.getOrNull()

    /** false — система не дала слухати ефір, і мовчання нічого не означає. */
    val canHear: Boolean get() = mdns != null || ssdp != null

    init {
        mdns?.let { loop(it, ::onMdns) }
        ask?.let { loop(it, ::onMdns) }
        ssdp?.let { loop(it, ::onSsdp) }
    }

    private fun openGroup(group: InetAddress, port: Int): MulticastSocket? {
        var s: MulticastSocket? = null
        return try {
            s = MulticastSocket(null)
            s.reuseAddress = true
            s.bind(InetSocketAddress(port))
            s.joinGroup(InetSocketAddress(group, port), nif)
            if (port == 5353) runCatching {
                s.joinGroup(InetSocketAddress(InetAddress.getByName("ff02::fb"), port), nif)
            }
            s.soTimeout = 500
            s
        } catch (_: Exception) {
            s?.close()
            null
        }
    }

    private fun loop(s: DatagramSocket, handle: (String, DatagramPacket) -> Unit) {
        thread(isDaemon = true, name = "netguard-listen") {
            val buf = ByteArray(9000)
            while (running) {
                val p = DatagramPacket(buf, buf.size)
                try {
                    s.receive(p)
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (_: Exception) {
                    break
                }
                val from = p.address ?: continue
                val ip = plain(from) ?: continue
                if (ip in self) continue
                runCatching {
                    if (from is Inet6Address) Mac.fromLinkLocal(from.address)?.let { merge(ip, Announced(mac = it)) }
                    if (s === mdns) pair(ip, from is Inet6Address, p)
                    handle(links[ip] ?: ip, p)
                }
            }
        }
    }

    /**
     * Android шле той самий запит двічі: через IPv4 і через IPv6. Однакові пакети, що прийшли майже
     * одночасно, — один пристрій. Якщо так збіглося у кількох пристроїв, не вгадуємо, чекаємо наступного разу.
     */
    private fun pair(ip: String, v6: Boolean, p: DatagramPacket) {
        val now = System.nanoTime() / 1_000_000
        val hash = p.data.copyOfRange(p.offset, p.offset + p.length).contentHashCode()
        val ready = ArrayList<Pair<String, String>>()
        synchronized(recent) {
            recent.addLast(Heard(ip, v6, hash, p.length, now))
            // рішення — із запізненням, щоб побачити всіх, хто сказав те саме
            while (recent.isNotEmpty() && (now - recent.first().at > 3 * SAME_MS || recent.size > 400)) {
                val h = recent.removeFirst()
                if (h.done) continue
                val same = recent.filter { it.hash == h.hash && it.len == h.len && it.at - h.at <= SAME_MS } + h
                same.forEach { it.done = true }
                val four = same.filter { !it.v6 }.map { it.ip }.distinct()
                val six = same.filter { it.v6 }.map { it.ip }.distinct()
                if (four.size == 1 && six.size == 1) ready.add(six[0] to four[0])
            }
        }
        ready.forEach { (six, four) -> link(six, four) }
    }

    private fun link(six: String, four: String) {
        if (links.putIfAbsent(six, four) != null) return
        announced.remove(six)?.let { merge(four, it) }
        onLink(six, four)
        onNews(four)
    }

    /** Вмикає або вимикає запит точної моделі у телефонів, що шукають телевізор. */
    fun askModels(on: Boolean) {
        if (on == (probe != null)) return
        if (on) {
            probe = runCatching {
                ModelProbe(selfIp) { ip, ua -> merge(ip, Announced(agents = setOf(ua))); onNews(ip) }
            }.getOrNull()
        } else {
            probe?.close()
            probe = null
        }
    }

    /** Просить усіх у мережі назвати свої сервіси. */
    fun askEveryone() {
        val s = ask ?: return
        SERVICES.chunked(6).forEach { part ->
            val q = DnsPacket.query(part.map { DnsPacket.Question("$it.local", DnsPacket.PTR) })
            runCatching { s.send(DatagramPacket(q, q.size, mdnsGroup, 5353)) }
        }
    }

    private fun onMdns(ip: String, p: DatagramPacket) {
        val m = DnsPacket.parse(p.data, p.length) ?: return
        if (!m.isResponse) {
            val asked = m.questions.mapNotNull { serviceOf(it.name) }.toSet()
            if (asked.isNotEmpty() && merge(ip, Announced(asked = asked))) onNews(ip)
            m.questions.mapNotNull { DeviceGuess.seekFromMdns(it.name) }.distinct().forEach { onSeek(ip, it) }
            return
        }
        val names = HashSet<String>()
        val services = HashSet<String>()
        val txt = LinkedHashMap<String, String>()
        for (r in m.records) {
            when (r.type) {
                // ім'я належить адресі із запису, а не обов'язково відправнику
                DnsPacket.A -> r.data?.let { owner ->
                    if (r.name.endsWith(".local", true)) Presence.cleanName(r.name)?.let { n -> merge(owner, Announced(names = setOf(n))) }
                }
                DnsPacket.PTR -> serviceOf(r.name)?.let(services::add)
                DnsPacket.SRV -> serviceOf(r.name)?.let(services::add)
                DnsPacket.TXT -> {
                    val svc = serviceOf(r.name)
                    svc?.let(services::add)
                    txt.putAll(r.txt.filterKeys { it in TXT_KEYS })
                    if (svc == QUICK_SHARE) r.txt["n"]?.let(VendorGuess::quickShareName)?.let(names::add)
                }
            }
            // Xiaomi кладе назву телефону просто в ім'я сервісу
            listOfNotNull(r.name, r.data).forEach { s ->
                if ("_mi-connect" in s) miName.find(s)?.groupValues?.get(1)?.let(names::add)
            }
        }
        if (names.isNotEmpty()) merge(ip, Announced(names = names))
        if (services.isNotEmpty() || txt.isNotEmpty()) merge(ip, Announced(services = services, txt = txt))
    }

    private fun onSsdp(ip: String, p: DatagramPacket) {
        val text = String(p.data, 0, p.length, Charsets.UTF_8)
        if (!text.startsWith("M-SEARCH", true)) return
        fun header(n: String) = text.lineSequence().firstOrNull { it.startsWith("$n:", true) }?.substringAfter(':')?.trim()
        val st = header("ST") ?: return
        header("USER-AGENT")?.take(300)?.takeIf { it.isNotEmpty() }
            ?.let { if (merge(ip, Announced(agents = setOf(it)))) onNews(ip) }
        if ("dial-multiscreen-org" in st && p.address is Inet4Address) probe?.ssdpReply(st)?.let { r ->
            runCatching { ssdp?.send(DatagramPacket(r, r.size, p.address, p.port)) }
        }
        DeviceGuess.seekFromSsdp(st)?.let { onSeek(ip, it) }
    }

    @Synchronized
    private fun merge(ip: String, a: Announced): Boolean {
        if (announced.size > 4096 && !announced.containsKey(ip)) return false
        val old = announced[ip]
        val new = (old ?: Announced()) + a
        announced[ip] = new
        return new != old
    }

    private class Heard(val ip: String, val v6: Boolean, val hash: Int, val len: Int, val at: Long, var done: Boolean = false)

    override fun close() {
        running = false
        askModels(false)
        listOf(mdns, ssdp, ask).forEach { runCatching { it?.close() } }
    }

    companion object {
        private const val SAME_MS = 250L
        private const val QUICK_SHARE = "_fc9f5ed42c8a"
        private val miName = Regex("\"nm\":\"([^\"]{2,40})\"")

        /** Адреса без назви інтерфейсу («%wlan0»). */
        private fun plain(a: InetAddress): String? = a.hostAddress?.substringBefore('%')

        private val SERVICES = listOf(
            "_googlecast._tcp", "_amzn-wplay._tcp", "_androidtvremote2._tcp", "_airplay._tcp", "_raop._tcp",
            "_companion-link._tcp", "_apple-mobdev2._tcp", "_device-info._tcp", "_spotify-connect._tcp",
            "_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_smb._tcp",
            "_workstation._tcp", "_hap._tcp", "_miio._udp", "_FC9F5ED42C8A._tcp", "_mi-connect._udp", "_samsungmsf._tcp", "_http._tcp"
        )
        private val TXT_KEYS = setOf("fn", "md", "model", "rpmd")
        private val serviceRe = Regex("(_[a-z0-9-]+)\\._(?:tcp|udp)\\.local$", RegexOption.IGNORE_CASE)

        fun serviceOf(name: String): String? =
            serviceRe.find(name)?.groupValues?.get(1)?.lowercase()?.takeIf { it != "_dns-sd" }
    }
}
