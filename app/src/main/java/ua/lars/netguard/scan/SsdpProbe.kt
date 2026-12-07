package ua.lars.netguard.scan

import android.content.Context
import android.net.wifi.WifiManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.TimeUnit

/** Дані з UPnP-опису пристрою (найточніше джерело моделі). */
data class UpnpInfo(
    val ip: String,
    val server: String? = null,
    val manufacturer: String? = null,
    val modelName: String? = null,
    val modelNumber: String? = null,
    val friendlyName: String? = null,
    val deviceType: String? = null
)

private class RawUpnp(val ip: String) {
    var server: String? = null
    var location: String? = null
    var manufacturer: String? = null
    var modelName: String? = null
    var modelNumber: String? = null
    var friendlyName: String? = null
    var deviceType: String? = null
    fun toInfo() = UpnpInfo(ip, server, manufacturer, modelName, modelNumber, friendlyName, deviceType)
}

object SsdpProbe {

    private val http = OkHttpClient.Builder()
        .connectTimeout(2, TimeUnit.SECONDS)
        .readTimeout(3, TimeUnit.SECONDS)
        .retryOnConnectionFailure(false)
        .build()

    /** Розсилає M-SEARCH і збирає UPnP-пристрої мережі, мапа ip -> UpnpInfo. */
    suspend fun discover(context: Context, timeoutMs: Int = 3500): Map<String, UpnpInfo> =
        withContext(Dispatchers.IO) {
            val raw = LinkedHashMap<String, RawUpnp>()
            val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            val lock = wifi?.createMulticastLock("netguard-ssdp")?.apply {
                setReferenceCounted(true)
                runCatching { acquire() }
            }
            try {
                val group = InetAddress.getByName("239.255.255.250")
                DatagramSocket().use { sock ->
                    sock.soTimeout = 700
                    sock.broadcast = true
                    val msg = (
                        "M-SEARCH * HTTP/1.1\r\n" +
                            "HOST: 239.255.255.250:1900\r\n" +
                            "MAN: \"ssdp:discover\"\r\n" +
                            "MX: 2\r\n" +
                            "ST: ssdp:all\r\n\r\n"
                        ).toByteArray()
                    repeat(2) {
                        runCatching { sock.send(DatagramPacket(msg, msg.size, group, 1900)) }
                        runCatching { Thread.sleep(120) }
                    }
                    val deadline = System.currentTimeMillis() + timeoutMs
                    val buf = ByteArray(4096)
                    while (System.currentTimeMillis() < deadline) {
                        val resp = DatagramPacket(buf, buf.size)
                        try {
                            sock.receive(resp)
                        } catch (_: SocketTimeoutException) {
                            continue
                        } catch (_: Throwable) {
                            break
                        }
                        val ip = resp.address?.hostAddress ?: continue
                        val text = resp.data.decodeToString(0, resp.length)
                        val cur = raw.getOrPut(ip) { RawUpnp(ip) }
                        header(text, "SERVER")?.let { cur.server = it }
                        header(text, "LOCATION")?.let { if (cur.location == null) cur.location = it }
                    }
                }
            } catch (_: Throwable) {
                // мережа без UPnP — повертаємо що зібрали
            } finally {
                runCatching { lock?.release() }
            }

            raw.values.forEach { r -> r.location?.let { runCatching { enrich(r, it) } } }
            raw.mapValues { (_, r) -> r.toInfo() }
        }

    private fun enrich(r: RawUpnp, location: String) {
        val req = Request.Builder().url(location).header("User-Agent", "NetGuard/1.0").build()
        http.newCall(req).execute().use { resp ->
            val xml = resp.body?.string().orEmpty()
            r.manufacturer = tag(xml, "manufacturer") ?: r.manufacturer
            r.modelName = tag(xml, "modelName") ?: r.modelName
            r.modelNumber = tag(xml, "modelNumber") ?: r.modelNumber
            r.friendlyName = tag(xml, "friendlyName") ?: r.friendlyName
            r.deviceType = tag(xml, "deviceType") ?: r.deviceType
        }
    }

    private fun tag(xml: String, name: String): String? =
        Regex("<$name>([^<]+)</$name>", RegexOption.IGNORE_CASE)
            .find(xml)?.groupValues?.getOrNull(1)?.trim()?.takeIf { it.isNotBlank() }

    private fun header(text: String, name: String): String? =
        text.lineSequence()
            .firstOrNull { it.startsWith("$name:", ignoreCase = true) }
            ?.substringAfter(":")?.trim()?.takeIf { it.isNotBlank() }
}
