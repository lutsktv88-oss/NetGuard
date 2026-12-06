package ua.lars.netguard.fingerprint

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket

object RtspProbe {
    /** Надсилає RTSP OPTIONS і повертає рядок Server (часто містить вендора камери). */
    suspend fun serverHeader(ip: String, port: Int = 554, timeoutMs: Int = 1200): String? =
        withContext(Dispatchers.IO) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, port), timeoutMs)
                    s.soTimeout = timeoutMs
                    val req = "OPTIONS rtsp://$ip:$port/ RTSP/1.0\r\nCSeq: 1\r\n" +
                        "User-Agent: NetGuard\r\n\r\n"
                    s.getOutputStream().apply { write(req.toByteArray()); flush() }
                    val buf = ByteArray(2048)
                    val n = s.getInputStream().read(buf)
                    if (n <= 0) return@withContext null
                    val resp = String(buf, 0, n)
                    resp.lineSequence()
                        .firstOrNull { it.startsWith("Server:", ignoreCase = true) }
                        ?.substringAfter(":")?.trim()
                }
            } catch (_: Throwable) {
                null
            }
        }
}
