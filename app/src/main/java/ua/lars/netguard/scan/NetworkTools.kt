package ua.lars.netguard.scan

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import java.net.Inet4Address

data class NetworkEnv(
    val localIp: String,
    val gatewayIp: String?,
    val prefixLength: Int,
    val subnetCidr: String,
    val interfaceName: String?,
    val hosts: List<String>
)

object NetworkTools {

    /**
     * Визначає активну IPv4-мережу через ConnectivityManager.
     * Не потребує дозволу на локацію (на відміну від WifiManager.getConnectionInfo).
     */
    fun currentNetwork(context: Context): NetworkEnv? {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return null
        val active = cm.activeNetwork ?: return null
        return envOf(cm.getLinkProperties(active) ?: return null)
    }

    /** Найширша підмережа, яку перевіряємо повністю в режимі «Хто в мережі» (1022 адреси). */
    const val WIDEST_LAN = 22

    /** Саме Wi-Fi (або Ethernet), навіть якщо основним з'єднанням зараз є VPN чи мобільний інтернет. */
    @Suppress("DEPRECATION")
    fun wifiNetwork(context: Context): Pair<Network, NetworkEnv>? {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return null
        return cm.allNetworks.firstNotNullOfOrNull { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@firstNotNullOfOrNull null
            val local = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            if (!local || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@firstNotNullOfOrNull null
            cm.getLinkProperties(n)?.let(::envOf)?.let { n to it }
        }
    }

    fun lanHosts(e: NetworkEnv): List<String> {
        val prefix = e.prefixLength.coerceAtLeast(WIDEST_LAN)
        return TargetParser.parse("${networkAddress(e.localIp, prefix)}/$prefix").hosts
    }

    private fun envOf(lp: LinkProperties): NetworkEnv? {
        val link = lp.linkAddresses.firstOrNull { it.address is Inet4Address && !it.address.isLoopbackAddress }
            ?: return null
        val localIp = link.address.hostAddress ?: return null
        val prefix = link.prefixLength.toInt()

        // Шлюз із таблиці маршрутів (default route)
        val gateway = lp.routes
            .firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway?.hostAddress

        val hosts = enumerateHosts(localIp, prefix)
        val network = networkAddress(localIp, prefix)

        return NetworkEnv(
            localIp = localIp,
            gatewayIp = gateway,
            prefixLength = prefix,
            subnetCidr = "$network/$prefix",
            interfaceName = lp.interfaceName,
            hosts = hosts
        )
    }

    fun ipToLong(ip: String): Long {
        val p = ip.split(".")
        return (p[0].toLong() shl 24) or (p[1].toLong() shl 16) or (p[2].toLong() shl 8) or p[3].toLong()
    }

    private fun longToIp(v: Long): String =
        "${(v shr 24) and 0xff}.${(v shr 16) and 0xff}.${(v shr 8) and 0xff}.${v and 0xff}"

    fun networkAddress(ip: String, prefix: Int): String {
        val mask = if (prefix == 0) 0L else (0xffffffffL shl (32 - prefix)) and 0xffffffffL
        return longToIp(ipToLong(ip) and mask)
    }

    /**
     * Повертає список хостів для сканування. Для префіксів вужчих за /24
     * (велика мережа) обмежуємось /24 навколо локальної адреси, щоб не
     * перевантажувати телефон десятками тисяч адрес.
     */
    fun enumerateHosts(ip: String, prefix: Int, hardLimit: Int = 512): List<String> {
        val effectivePrefix = if (prefix < 24) 24 else prefix
        val mask = if (effectivePrefix == 0) 0L else (0xffffffffL shl (32 - effectivePrefix)) and 0xffffffffL
        val ipLong = ipToLong(ip)
        val net = ipLong and mask
        val broadcast = net or (mask.inv() and 0xffffffffL)
        val result = ArrayList<String>()
        var h = net + 1
        while (h < broadcast && result.size < hardLimit) {
            result.add(longToIp(h))
            h++
        }
        return result
    }
}
