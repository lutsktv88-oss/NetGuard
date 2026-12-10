package ua.lars.netguard.fingerprint

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.util.concurrent.TimeUnit

/** Точні дані про пристрій з його власного API (без пароля, лише читання). */
data class DeviceInfo(
    val source: String,          // "ONVIF" / "Hikvision ISAPI"
    val manufacturer: String?,
    val model: String?,
    val firmware: String?,
    val serial: String?,
    val unauthenticated: Boolean // віддав без пароля
)

object DeviceInfoProbe {

    private val client = OkHttpClient.Builder()
        .connectTimeout(2, TimeUnit.SECONDS)
        .readTimeout(3, TimeUnit.SECONDS)
        .followRedirects(false)
        .retryOnConnectionFailure(false)
        .build()

    private fun tag(xml: String, name: String): String? =
        Regex("<(?:[a-zA-Z0-9]+:)?$name>([^<]{1,120})</(?:[a-zA-Z0-9]+:)?$name>")
            .find(xml)?.groupValues?.get(1)?.trim()?.takeIf { it.isNotEmpty() }

    /**
     * ONVIF GetDeviceInformation — стандарт для IP-камер і NVR усіх вендорів.
     * Якщо камера відповідає без авторизації — отримуємо точну модель і прошивку,
     * а сам факт відповіді — це витік інформації (знахідка).
     */
    suspend fun onvif(ip: String, port: Int): DeviceInfo? = withContext(Dispatchers.IO) {
        val body = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>
<GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/>
</s:Body></s:Envelope>"""
        try {
            val req = Request.Builder()
                .url("http://$ip:$port/onvif/device_service")
                .post(body.toRequestBody("application/soap+xml; charset=utf-8".toMediaType()))
                .header("User-Agent", "NetGuard/1.1")
                .build()
            client.newCall(req).execute().use { resp ->
                if (resp.code != 200) return@withContext null
                val xml = resp.body?.string().orEmpty()
                if (!xml.contains("GetDeviceInformationResponse")) return@withContext null
                DeviceInfo(
                    source = "ONVIF",
                    manufacturer = tag(xml, "Manufacturer"),
                    model = tag(xml, "Model"),
                    firmware = tag(xml, "FirmwareVersion"),
                    serial = tag(xml, "SerialNumber"),
                    unauthenticated = true
                )
            }
        } catch (_: Throwable) {
            null
        }
    }

    /** Hikvision ISAPI /System/deviceInfo — у нормі вимагає пароль (401). */
    suspend fun hikvision(ip: String, port: Int): DeviceInfo? = withContext(Dispatchers.IO) {
        try {
            val req = Request.Builder()
                .url("http://$ip:$port/ISAPI/System/deviceInfo")
                .header("User-Agent", "NetGuard/1.1")
                .build()
            client.newCall(req).execute().use { resp ->
                if (resp.code != 200) return@withContext null
                val xml = resp.body?.string().orEmpty()
                if (!xml.contains("DeviceInfo")) return@withContext null
                DeviceInfo(
                    source = "Hikvision ISAPI",
                    manufacturer = "Hikvision",
                    model = tag(xml, "model"),
                    firmware = tag(xml, "firmwareVersion"),
                    serial = tag(xml, "serialNumber"),
                    unauthenticated = true
                )
            }
        } catch (_: Throwable) {
            null
        }
    }
}
