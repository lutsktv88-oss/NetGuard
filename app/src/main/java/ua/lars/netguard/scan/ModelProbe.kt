package ua.lars.netguard.scan

import java.io.Closeable
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import kotlin.concurrent.thread

/**
 * Дізнається точну модель телефону, який шукає телевізор через DIAL. На його запит відповідаємо
 * «тут NetGuard»; телефон просить опис пристрою і в заголовку User-Agent називає свою модель.
 * Ім'я в описі чесне, програм для запуску немає, тож транслювати сюди нічого не можна.
 */
class ModelProbe(selfIp: String, private val onAgent: (ip: String, agent: String) -> Unit) : Closeable {

    private val server = ServerSocket(0, 16, InetAddress.getByName(selfIp))
    private val uuid = UUID.randomUUID().toString()
    private val base = "http://$selfIp:${server.localPort}"

    init {
        thread(isDaemon = true, name = "netguard-probe") {
            while (!server.isClosed) {
                val s = runCatching { server.accept() }.getOrNull() ?: continue
                runCatching { s.use(::serve) }
            }
        }
    }

    fun ssdpReply(st: String): ByteArray = (
        "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=60\r\nEXT:\r\nLOCATION: $base/dd.xml\r\n" +
            "SERVER: Android UPnP/1.1 NetGuard/1.0\r\nST: $st\r\nUSN: uuid:$uuid::$st\r\n\r\n"
        ).toByteArray()

    private fun serve(s: Socket) {
        s.soTimeout = 1500
        val buf = ByteArray(8192)
        var n = 0
        while (n < buf.size) {
            val r = s.getInputStream().read(buf, n, buf.size - n)
            if (r < 0) break
            n += r
            if (String(buf, 0, n, Charsets.ISO_8859_1).contains("\r\n\r\n")) break
        }
        val lines = String(buf, 0, n, Charsets.ISO_8859_1).lines()
        lines.firstOrNull { it.startsWith("User-Agent:", true) }?.substringAfter(':')?.trim()?.take(300)
            ?.takeIf { it.isNotEmpty() }?.let { ua -> s.inetAddress.hostAddress?.let { onAgent(it, ua) } }
        val found = lines.first().split(' ').getOrNull(1) == "/dd.xml"
        val body = (if (found) XML.replace("@", uuid) else "").toByteArray()
        s.getOutputStream().apply {
            write(
                ("HTTP/1.1 ${if (found) "200 OK" else "404 Not Found"}\r\nContent-Type: text/xml; charset=utf-8\r\n" +
                    "Application-URL: $base/apps/\r\nContent-Length: ${body.size}\r\nConnection: close\r\n\r\n").toByteArray()
            )
            write(body)
            flush()
        }
    }

    override fun close() = server.close()

    private companion object {
        const val XML = "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\">" +
            "<specVersion><major>1</major><minor>0</minor></specVersion><device>" +
            "<deviceType>urn:dial-multiscreen-org:device:dial:1</deviceType>" +
            "<friendlyName>NetGuard</friendlyName><manufacturer>NetGuard</manufacturer>" +
            "<modelName>NetGuard</modelName><UDN>uuid:@</UDN></device></root>"
    }
}
