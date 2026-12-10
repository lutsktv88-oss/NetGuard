package ua.lars.netguard.fingerprint

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

data class HttpBanner(
    val port: Int,
    val scheme: String,
    val status: Int,
    val server: String?,
    val authRealm: String?,
    val title: String?,
    val bodySnippet: String,
    val certSubject: String?,
    val certNotAfter: Long? = null,       // мс epoch
    val certSelfSigned: Boolean? = null,
    val certKeyBits: Int? = null,
    val certSigAlg: String? = null,
    val hasLoginForm: Boolean = false,
    val redirectedToHttps: Boolean = false
)

object HttpProbe {

    // Локальні пристрої масово мають самопідписані сертифікати — для сканування
    // нам не потрібна валідація, лише зчитування банерів. Клієнт живе тільки в
    // межах застосунку і використовується виключно для аудиту власної мережі.
    private val client: OkHttpClient by lazy { buildTrustAllClient() }

    private val titleRegex = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
    private val realmRegex = Regex("realm=\"?([^\",]+)\"?", RegexOption.IGNORE_CASE)

    suspend fun probe(ip: String, port: Int, https: Boolean): HttpBanner? = withContext(Dispatchers.IO) {
        val scheme = if (https) "https" else "http"
        val url = "$scheme://$ip:$port/"
        try {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "NetGuard/1.0 (security-audit)")
                .header("Accept", "*/*")
                .build()
            client.newCall(req).execute().use { resp ->
                val body = resp.peekBody(16 * 1024).string()
                val title = titleRegex.find(body)?.groupValues?.get(1)?.trim()?.take(120)
                val realm = resp.header("WWW-Authenticate")?.let { realmRegex.find(it)?.groupValues?.get(1) }
                val cert = try {
                    resp.handshake?.peerCertificates?.firstOrNull() as? X509Certificate
                } catch (_: Throwable) { null }
                val certSubject = cert?.subjectX500Principal?.name
                val keyBits = cert?.publicKey?.let { k ->
                    when (k) {
                        is java.security.interfaces.RSAKey -> k.modulus.bitLength()
                        is java.security.interfaces.ECKey -> k.params.order.bitLength()
                        else -> null
                    }
                }
                val lowBody = body.lowercase()
                val loginForm = lowBody.contains("type=\"password\"") || lowBody.contains("type='password'") ||
                    lowBody.contains("type=password")
                HttpBanner(
                    port = port,
                    scheme = scheme,
                    status = resp.code,
                    server = resp.header("Server"),
                    authRealm = realm,
                    title = title,
                    bodySnippet = body.take(2048),
                    certSubject = certSubject,
                    certNotAfter = cert?.notAfter?.time,
                    certSelfSigned = cert?.let { it.subjectX500Principal == it.issuerX500Principal },
                    certKeyBits = keyBits,
                    certSigAlg = cert?.sigAlgName,
                    hasLoginForm = loginForm,
                    redirectedToHttps = !https && resp.request.url.isHttps
                )
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun buildTrustAllClient(): OkHttpClient {
        val trustAll = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        val ssl = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trustAll), java.security.SecureRandom())
        }
        return OkHttpClient.Builder()
            .connectTimeout(2, TimeUnit.SECONDS)
            .readTimeout(3, TimeUnit.SECONDS)
            .writeTimeout(2, TimeUnit.SECONDS)
            .retryOnConnectionFailure(false)
            .followRedirects(true)
            .sslSocketFactory(ssl.socketFactory, trustAll)
            .hostnameVerifier { _, _ -> true }
            .build()
    }
}
