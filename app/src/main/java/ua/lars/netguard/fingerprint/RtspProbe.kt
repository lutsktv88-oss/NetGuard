package ua.lars.netguard.fingerprint

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket

object RtspProbe {

    /** Надсилає RTSP OPTIONS і повертає рядок Server (часто містить вендора камери). */
    suspend fun serverHeader(ip: String, port: Int = 554, timeoutMs: Int = 1200): String? =
        withContext(Dispatchers.IO) {
            val resp = exchange(ip, port, "OPTIONS rtsp://$ip:$port/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: NetGuard\r\n\r\n", timeoutMs)
                ?: return@withContext null
            resp.lineSequence()
                .firstOrNull { it.startsWith("Server:", ignoreCase = true) }
                ?.substringAfter(":")?.trim()
        }

    /** Типові шляхи основного потоку популярних камер. */
    private val PATHS = listOf(
        "/",
        "/Streaming/Channels/101",                       // Hikvision
        "/cam/realmonitor?channel=1&subtype=0",          // Dahua / Amcrest
        "/stream1",                                      // TP-Link Tapo / VIGI
        "/h264Preview_01_main",                          // Reolink
        "/live",
        "/onvif1"
    )

    /**
     * Перевіряє, чи віддає камера відеопотік БЕЗ пароля (RTSP DESCRIBE без облікових
     * даних). 401 — добре (потрібна авторизація), 200 із SDP — потік відкритий.
     * Повертає шлях відкритого потоку або null.
     */
    suspend fun findOpenStream(ip: String, port: Int = 554, timeoutMs: Int = 1500): String? =
        withContext(Dispatchers.IO) {
            var cseq = 2
            for (path in PATHS) {
                val url = "rtsp://$ip:$port$path"
                val req = "DESCRIBE $url RTSP/1.0\r\nCSeq: ${cseq++}\r\nAccept: application/sdp\r\nUser-Agent: NetGuard\r\n\r\n"
                val resp = exchange(ip, port, req, timeoutMs) ?: continue
                val status = resp.lineSequence().firstOrNull().orEmpty()
                if (status.contains(" 200") && (resp.contains("m=video", true) || resp.contains("application/sdp", true))) {
                    return@withContext path
                }
            }
            null
        }

    private fun exchange(ip: String, port: Int, request: String, timeoutMs: Int): String? =
        try {
            Socket().use { s ->
                s.connect(InetSocketAddress(ip, port), timeoutMs)
                s.soTimeout = timeoutMs
                s.getOutputStream().apply { write(request.toByteArray()); flush() }
                val buf = ByteArray(4096)
                val sb = StringBuilder()
                val input = s.getInputStream()
                val deadline = System.currentTimeMillis() + timeoutMs
                while (System.currentTimeMillis() < deadline && sb.length < 8192) {
                    val n = try { input.read(buf) } catch (_: Throwable) { -1 }
                    if (n <= 0) break
                    sb.append(String(buf, 0, n))
                    // заголовки + тіло SDP (якщо є) зазвичай приходять одним-двома пакетами
                    if (sb.contains("\r\n\r\n") && !sb.contains("Content-Length", true)) break
                    if (sb.contains("m=video", true) || sb.contains("m=audio", true)) break
                    if (sb.startsWith("RTSP/1.0 4") || sb.startsWith("RTSP/1.0 5")) break
                }
                sb.toString().ifEmpty { null }
            }
        } catch (_: Throwable) {
            null
        }
}
