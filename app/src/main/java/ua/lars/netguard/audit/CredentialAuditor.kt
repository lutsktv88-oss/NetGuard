package ua.lars.netguard.audit

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import ua.lars.netguard.data.DeviceType
import ua.lars.netguard.data.PortInfo
import ua.lars.netguard.data.WeakCredential
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/**
 * Опційний етап: перевірка, чи приймає пристрій ЗАВОДСЬКИЙ пароль.
 *
 * Оборонна перевірка конфігурації власної мережі (так само роблять Nessus,
 * OpenVAS тощо): пробуємо лише документовані заводські пари з [DefaultCredentials],
 * по кілька на сервіс, послідовно, із зупинкою на першому успіху. Знайшовши
 * робочу пару, НІЧОГО не робимо з пристроєм — лише повідомляємо «змініть пароль».
 * Це не перебір за словником і не обхід блокувань.
 */
object CredentialAuditor {

    private const val TAG_UA = "NetGuard"

    private val client: OkHttpClient by lazy {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<out java.security.cert.X509Certificate>?, a: String?) {}
            override fun checkServerTrusted(c: Array<out java.security.cert.X509Certificate>?, a: String?) {}
            override fun getAcceptedIssuers() = arrayOf<java.security.cert.X509Certificate>()
        }
        val ssl = SSLContext.getInstance("TLS").apply { init(null, arrayOf(tm), SecureRandom()) }
        OkHttpClient.Builder()
            .connectTimeout(3, TimeUnit.SECONDS)
            .readTimeout(4, TimeUnit.SECONDS)
            .followRedirects(false)
            .retryOnConnectionFailure(false)
            .sslSocketFactory(ssl.socketFactory, tm)
            .hostnameVerifier { _, _ -> true }
            .build()
    }

    private val httpPorts = listOf(80, 81, 88, 8080, 8000, 8081, 8443, 443, 2020)
    private val httpAuthPaths = listOf(
        "/", "/ISAPI/Security/userCheck", "/axis-cgi/param.cgi?action=list",
        "/cgi-bin/luci", "/admin/", "/login.cgi"
    )

    /**
     * Перевіряє один пристрій. Повертає знайдені робочі заводські пари.
     * @param attemptDelayMs пауза між спробами, щоб не навантажувати пристрій.
     */
    suspend fun check(
        vendor: String?,
        type: DeviceType,
        ip: String,
        ports: List<PortInfo>,
        attemptDelayMs: Long = 150
    ): List<WeakCredential> = withContext(Dispatchers.IO) {
        val creds = DefaultCredentials.forDevice(vendor, type)
        if (creds.isEmpty()) return@withContext emptyList()
        val portSet = ports.map { it.port }.toSet()
        val out = ArrayList<WeakCredential>()

        // --- Веб-адмінка (HTTP Basic / Digest)
        val webPort = httpPorts.firstOrNull { it in portSet }
        if (webPort != null) {
            val https = webPort == 443 || webPort == 8443
            val target = findAuthEndpoint(ip, webPort, https)
            if (target != null) {
                for (cred in creds) {
                    if (tryHttp(target.first, target.second, cred)) {
                        out.add(WeakCredential("Веб (HTTP)", webPort, cred.user, cred.pass))
                        break
                    }
                    delay(attemptDelayMs)
                }
            }
        }

        // --- RTSP (камери)
        if (554 in portSet) {
            for (cred in creds) {
                if (tryRtsp(ip, 554, cred)) {
                    out.add(WeakCredential("Відео (RTSP)", 554, cred.user, cred.pass))
                    break
                }
                delay(attemptDelayMs)
            }
        }
        out
    }

    // ---------------- HTTP ----------------

    /** Знаходить URL, який вимагає HTTP-авторизацію (401). Повертає url + заголовок WWW-Authenticate. */
    private fun findAuthEndpoint(ip: String, port: Int, https: Boolean): Pair<String, String>? {
        val base = "${if (https) "https" else "http"}://$ip:$port"
        for (path in httpAuthPaths) {
            val url = base + path
            try {
                client.newCall(Request.Builder().url(url).header("User-Agent", TAG_UA).build()).execute().use { r ->
                    if (r.code == 401) {
                        val h = r.header("WWW-Authenticate") ?: "Basic realm=\"\""
                        return url to h
                    }
                }
            } catch (_: Throwable) { /* наступний шлях */ }
        }
        return null
    }

    private fun tryHttp(url: String, wwwAuth: String, cred: DefaultCredentials.Cred): Boolean {
        val header = if (wwwAuth.startsWith("Digest", true)) {
            digestHeader(wwwAuth, "GET", url, cred) ?: return false
        } else {
            val token = android.util.Base64.encodeToString(
                "${cred.user}:${cred.pass}".toByteArray(), android.util.Base64.NO_WRAP
            )
            "Basic $token"
        }
        return try {
            client.newCall(
                Request.Builder().url(url).header("Authorization", header).header("User-Agent", TAG_UA).build()
            ).execute().use { r -> r.code in 200..299 }
        } catch (_: Throwable) {
            false
        }
    }

    // ---------------- RTSP ----------------

    private fun tryRtsp(ip: String, port: Int, cred: DefaultCredentials.Cred): Boolean {
        val url = "rtsp://$ip:$port/"
        val challenge = rtspDescribe(ip, port, url, null) ?: return false
        if (challenge.first == 200) return true // потік без пароля — окремо ловиться в аудиті
        if (challenge.first != 401) return false
        val www = challenge.second ?: return false
        val auth = if (www.startsWith("Digest", true)) {
            digestHeader(www, "DESCRIBE", url, cred) ?: return false
        } else {
            "Basic " + android.util.Base64.encodeToString(
                "${cred.user}:${cred.pass}".toByteArray(), android.util.Base64.NO_WRAP
            )
        }
        val resp = rtspDescribe(ip, port, url, auth) ?: return false
        return resp.first == 200
    }

    /** Повертає (код відповіді, заголовок WWW-Authenticate?). */
    private fun rtspDescribe(ip: String, port: Int, url: String, auth: String?): Pair<Int, String?>? =
        try {
            Socket().use { s ->
                s.connect(InetSocketAddress(ip, port), 2500)
                s.soTimeout = 2500
                val req = buildString {
                    append("DESCRIBE $url RTSP/1.0\r\n")
                    append("CSeq: 1\r\n")
                    append("Accept: application/sdp\r\n")
                    auth?.let { append("Authorization: $it\r\n") }
                    append("User-Agent: $TAG_UA\r\n\r\n")
                }
                s.getOutputStream().apply { write(req.toByteArray()); flush() }
                val buf = ByteArray(2048)
                val sb = StringBuilder()
                val input = s.getInputStream()
                val deadline = System.currentTimeMillis() + 2500
                while (System.currentTimeMillis() < deadline && sb.length < 4096) {
                    val n = try { input.read(buf) } catch (_: Throwable) { -1 }
                    if (n <= 0) break
                    sb.append(String(buf, 0, n))
                    if (sb.contains("\r\n\r\n")) break
                }
                val first = sb.lineSequence().firstOrNull().orEmpty()
                val code = Regex("RTSP/1\\.0 (\\d{3})").find(first)?.groupValues?.get(1)?.toIntOrNull() ?: return null
                val www = sb.lineSequence().firstOrNull { it.startsWith("WWW-Authenticate", true) }
                    ?.substringAfter(":")?.trim()
                code to www
            }
        } catch (_: Throwable) {
            null
        }

    // ---------------- Digest (RFC 2617, MD5) ----------------

    private fun digestHeader(www: String, method: String, url: String, cred: DefaultCredentials.Cred): String? {
        val params = parseAuthParams(www)
        val realm = params["realm"] ?: return null
        val nonce = params["nonce"] ?: return null
        val qop = params["qop"]?.split(",")?.map { it.trim() }?.firstOrNull { it == "auth" }
        val opaque = params["opaque"]
        val uri = runCatching {
            if (url.startsWith("rtsp", true)) url
            else java.net.URL(url).let { it.path.ifEmpty { "/" } + (it.query?.let { q -> "?$q" } ?: "") }
        }.getOrDefault("/")

        val ha1 = md5("${cred.user}:$realm:${cred.pass}")
        val ha2 = md5("$method:$uri")
        val response: String
        val sb = StringBuilder()
        sb.append("Digest username=\"${cred.user}\", realm=\"$realm\", nonce=\"$nonce\", uri=\"$uri\"")
        if (qop != null) {
            val nc = "00000001"
            val cnonce = randomHex()
            response = md5("$ha1:$nonce:$nc:$cnonce:$qop:$ha2")
            sb.append(", qop=$qop, nc=$nc, cnonce=\"$cnonce\"")
        } else {
            response = md5("$ha1:$nonce:$ha2")
        }
        sb.append(", response=\"$response\"")
        params["algorithm"]?.let { sb.append(", algorithm=$it") }
        opaque?.let { sb.append(", opaque=\"$it\"") }
        return sb.toString()
    }

    private val paramRe = Regex("(\\w+)=(?:\"([^\"]*)\"|([^,\\s]+))")

    private fun parseAuthParams(header: String): Map<String, String> {
        val body = header.substringAfter(' ', header)
        return paramRe.findAll(body).associate { m ->
            m.groupValues[1].lowercase() to (m.groupValues[2].ifEmpty { m.groupValues[3] })
        }
    }

    private fun md5(s: String): String =
        MessageDigest.getInstance("MD5").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }

    private fun randomHex(): String {
        val b = ByteArray(8)
        SecureRandom().nextBytes(b)
        return b.joinToString("") { "%02x".format(it) }
    }
}
