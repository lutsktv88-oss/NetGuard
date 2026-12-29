package ua.lars.netguard.scan

import ua.lars.netguard.data.DeviceGuess
import ua.lars.netguard.data.TvSeek
import java.io.Closeable
import java.net.DatagramPacket
import java.net.DatagramSocket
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
    val txt: Map<String, String> = emptyMap()
)

/**
 * Слухає групові розсилки локальної мережі (mDNS і SSDP). Телефон, перш ніж показати кнопку
 * трансляції, розсилає всім «чи є тут телевізор?» — саме ці запити й ловимо.
 * Нічого не перехоплює: ці пакети адресовані всім у мережі. Хто створив — той і закриває.
 */
class LanListener(
    interfaceName: String?,
    private val selfIp: String,
    private val onSeek: (ip: String, seek: TvSeek) -> Unit
) : Closeable {

    val announced = ConcurrentHashMap<String, Announced>()

    @Volatile private var running = true
    private val nif: NetworkInterface? = interfaceName?.let { runCatching { NetworkInterface.getByName(it) }.getOrNull() }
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
            s.soTimeout = 500
            s
        } catch (_: Exception) {
            s?.close()
            null
        }
    }

    private fun loop(s: DatagramSocket, handle: (String, ByteArray, Int) -> Unit) {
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
                val ip = p.address?.hostAddress ?: continue
                if (ip != selfIp) runCatching { handle(ip, buf, p.length) }
            }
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

    private fun onMdns(ip: String, buf: ByteArray, len: Int) {
        val m = DnsPacket.parse(buf, len) ?: return
        if (!m.isResponse) {
            m.questions.mapNotNull { DeviceGuess.seekFromMdns(it.name) }.distinct().forEach { onSeek(ip, it) }
            return
        }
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
                DnsPacket.TXT -> { serviceOf(r.name)?.let(services::add); txt.putAll(r.txt.filterKeys { it in TXT_KEYS }) }
            }
        }
        if (services.isNotEmpty() || txt.isNotEmpty()) merge(ip, Announced(services = services, txt = txt))
    }

    private fun onSsdp(ip: String, buf: ByteArray, len: Int) {
        val text = String(buf, 0, len, Charsets.UTF_8)
        if (!text.startsWith("M-SEARCH", true)) return
        val st = text.lineSequence().firstOrNull { it.startsWith("ST:", true) }?.substringAfter(':')?.trim() ?: return
        DeviceGuess.seekFromSsdp(st)?.let { onSeek(ip, it) }
    }

    @Synchronized
    private fun merge(ip: String, a: Announced) {
        if (announced.size > 4096 && !announced.containsKey(ip)) return
        val old = announced[ip] ?: Announced()
        announced[ip] = Announced(old.names + a.names, old.services + a.services, old.txt + a.txt)
    }

    override fun close() {
        running = false
        listOf(mdns, ssdp, ask).forEach { runCatching { it?.close() } }
    }

    companion object {
        private val SERVICES = listOf(
            "_googlecast._tcp", "_amzn-wplay._tcp", "_androidtvremote2._tcp", "_airplay._tcp", "_raop._tcp",
            "_companion-link._tcp", "_apple-mobdev2._tcp", "_device-info._tcp", "_spotify-connect._tcp",
            "_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_smb._tcp",
            "_workstation._tcp", "_hap._tcp", "_miio._udp", "_http._tcp"
        )
        private val TXT_KEYS = setOf("fn", "md", "model", "rpmd")
        private val serviceRe = Regex("(_[a-z0-9-]+)\\._(?:tcp|udp)\\.local$", RegexOption.IGNORE_CASE)

        fun serviceOf(name: String): String? =
            serviceRe.find(name)?.groupValues?.get(1)?.lowercase()?.takeIf { it != "_dns-sd" }
    }
}
