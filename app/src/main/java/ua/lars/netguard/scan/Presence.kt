package ua.lars.netguard.scan

import ua.lars.netguard.data.SeenBy
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketTimeoutException

/** Чи є за адресою хоч хтось, навіть якщо в нього немає жодного відкритого порту. Усі виклики блокуючі. */
object Presence {

    fun ping(ip: String, timeoutMs: Int): Boolean =
        runCatching { InetAddress.getByName(ip).isReachable(timeoutMs) }.getOrDefault(false)

    /**
     * Для власної підмережі. Якщо пристрою немає, ядро не отримує ARP-відповіді й повертає
     * «No route to host» приблизно за 3 с. Якщо ж з'єднання просто «зависло» — адреса жива,
     * але пристрій відкидає пакети. Тому [silentMs] має бути помітно більшим за 3 с.
     * Під навантаженням ядро зрідка губить цю помилку, тож «мовчить» приймаємо лише після трьох збігів.
     */
    fun check(ip: String, pingMs: Int = 800, silentMs: Int = 5000, keepGoing: () -> Boolean = { true }): SeenBy? {
        if (ping(ip, pingMs)) return SeenBy.PING
        repeat(3) {
            if (!keepGoing()) return null
            val r = knock(ip, silentMs)
            if (r != SeenBy.SILENT) return r
        }
        return SeenBy.SILENT
    }

    private fun knock(ip: String, timeoutMs: Int): SeenBy? =
        try {
            Socket().use { it.connect(InetSocketAddress(ip, 62078), timeoutMs) }
            SeenBy.TCP
        } catch (_: SocketTimeoutException) {
            SeenBy.SILENT
        } catch (_: NoRouteToHostException) {
            null
        } catch (e: IOException) {
            if (refused(e)) SeenBy.TCP else null
        }

    private fun refused(e: Throwable): Boolean =
        generateSequence(e) { it.cause }.take(5).any {
            val m = it.message.orEmpty()
            m.contains("ECONNREFUSED") || m.contains("refused", ignoreCase = true)
        }

    fun openPorts(ip: String, ports: List<Int>, timeoutMs: Int): Set<Int> =
        ports.filterTo(HashSet()) { p ->
            runCatching { Socket().use { it.connect(InetSocketAddress(ip, p), timeoutMs) } }.isSuccess
        }

    /** Ім'я, яке роутер видав пристрою через DHCP. Питаємо сам роутер, бо «Приватний DNS» його обходить. */
    fun nameFromRouter(ip: String, gateway: String, timeoutMs: Int = 900): String? =
        askPtr(ip, InetAddress.getByName(gateway), 53, recursion = true, timeoutMs)

    /** Ім'я від самого пристрою через mDNS (iPhone, Mac, частина Android). */
    fun nameFromMdns(ip: String, timeoutMs: Int = 900): String? =
        askPtr(ip, InetAddress.getByName(ip), 5353, recursion = false, timeoutMs)

    private fun askPtr(ip: String, server: InetAddress, port: Int, recursion: Boolean, timeoutMs: Int): String? =
        runCatching {
            DatagramSocket().use { s ->
                s.soTimeout = timeoutMs
                s.connect(InetSocketAddress(server, port))
                val id = (1..0xfffe).random()
                val q = DnsPacket.query(listOf(DnsPacket.Question(DnsPacket.reverseName(ip), DnsPacket.PTR)), id, recursion)
                s.send(DatagramPacket(q, q.size))
                val buf = ByteArray(2048)
                val r = DatagramPacket(buf, buf.size)
                s.receive(r)
                DnsPacket.parse(buf, r.length)?.takeIf { it.isResponse }
                    ?.records?.firstOrNull { it.type == DnsPacket.PTR }?.data?.let(::cleanName)
            }
        }.getOrNull()

    /** Назва Windows-комп'ютера і його MAC через NetBIOS. */
    fun netbios(ip: String, timeoutMs: Int = 900): Pair<String?, String?> = runCatching {
        DatagramSocket().use { s ->
            s.soTimeout = timeoutMs
            s.connect(InetSocketAddress(ip, 137))
            val q = byteArrayOf(0x4e, 0x47, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 0x43, 0x4b) +
                ByteArray(30) { 0x41 } + byteArrayOf(0, 0, 0x21, 0, 1)
            s.send(DatagramPacket(q, q.size))
            val buf = ByteArray(1024)
            val r = DatagramPacket(buf, buf.size)
            s.receive(r)
            parseNetbios(buf, r.length)
        }
    }.getOrDefault(null to null)

    internal fun parseNetbios(b: ByteArray, len: Int): Pair<String?, String?> {
        val countAt = 56
        if (len <= countAt) return null to null
        val n = b[countAt].toInt() and 0xff
        val macAt = countAt + 1 + n * 18
        if (len < macAt + 6) return null to null
        var name: String? = null
        for (i in 0 until n) {
            val o = countAt + 1 + i * 18
            val suffix = b[o + 15].toInt()
            val group = b[o + 16].toInt() and 0x80 != 0
            if (suffix == 0 && !group && name == null) name = String(b, o, 15, Charsets.US_ASCII).trim()
        }
        val mac = (0..5).joinToString(":") { "%02X".format(b[macAt + it].toInt() and 0xff) }
        return name?.ifBlank { null } to mac.takeIf { it != "00:00:00:00:00:00" }
    }

    fun cleanName(raw: String): String? {
        val n = raw.trimEnd('.')
        if (n.endsWith("in-addr.arpa", true)) return null
        return n.substringBefore('.').trim().takeIf { it.isNotEmpty() && !it.all { c -> c.isDigit() || c == '-' } }
    }
}
