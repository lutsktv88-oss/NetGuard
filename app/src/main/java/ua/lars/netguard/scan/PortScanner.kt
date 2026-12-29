package ua.lars.netguard.scan

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket
import ua.lars.netguard.data.PortInfo

object PortScanner {

    /** Порти, що найкраще характеризують роутери, камери, принтери, NAS. */
    val PORTS: List<Pair<Int, String>> = listOf(
        21 to "ftp", 22 to "ssh", 23 to "telnet", 53 to "dns", 2323 to "telnet-alt",
        80 to "http", 81 to "http-alt", 88 to "http-hik",
        139 to "netbios", 443 to "https", 445 to "smb",
        515 to "lpd", 554 to "rtsp", 631 to "ipp",
        1883 to "mqtt", 2000 to "http-alt",
        3389 to "rdp", 5000 to "upnp-http", 5357 to "wsd", 5555 to "adb",
        2020 to "onvif-tapo", 8008 to "http-cast", 8888 to "http-alt",
        7547 to "tr069", 8000 to "http-hik", 8080 to "http-proxy",
        8081 to "http-alt", 8089 to "http-alt", 8291 to "winbox",
        8443 to "https-alt", 8728 to "mikrotik-api", 8729 to "mikrotik-api-ssl",
        9000 to "http-alt", 9100 to "jetdirect",
        34567 to "dvr", 37777 to "dahua", 49152 to "upnp"
    )

    /** Найшвидший набір для перевірки «живий / мертвий». */
    private val LIVENESS = intArrayOf(80, 443, 8080, 554, 22, 23, 8000, 37777, 9100, 445, 53, 7547)

    /**
     * Сканує список портів для одного хоста. Повертає відкриті порти.
     * [limiter] — спільний семафор, щоб не плодити тисячі сокетів одночасно.
     */
    suspend fun scanHost(
        ip: String,
        ports: List<Pair<Int, String>> = PORTS,
        timeoutMs: Int = 600,
        limiter: Semaphore
    ): List<PortInfo> = coroutineScope {
        ports.map { (port, service) ->
            async(Dispatchers.IO) {
                limiter.withPermit {
                    if (isOpen(ip, port, timeoutMs)) PortInfo(port, service) else null
                }
            }
        }.awaitAll().filterNotNull().sortedBy { it.port }
    }

    /** Швидка перевірка, чи хост відповідає на ping або хоч на один сервіс. */
    suspend fun isAlive(ip: String, timeoutMs: Int, limiter: Semaphore): Boolean =
        coroutineScope {
            val ping = async(Dispatchers.IO) { limiter.withPermit { Presence.ping(ip, timeoutMs) } }
            LIVENESS.map { port ->
                async(Dispatchers.IO) {
                    limiter.withPermit { isOpen(ip, port, timeoutMs) }
                }
            }.awaitAll().any { it } || ping.await()
        }

    private suspend fun isOpen(ip: String, port: Int, timeoutMs: Int): Boolean =
        withContext(Dispatchers.IO) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, port), timeoutMs)
                    true
                }
            } catch (_: Throwable) {
                false
            }
        }
}
