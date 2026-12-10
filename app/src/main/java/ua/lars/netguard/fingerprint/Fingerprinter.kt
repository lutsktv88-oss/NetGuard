package ua.lars.netguard.fingerprint

import ua.lars.netguard.data.DeviceType
import ua.lars.netguard.data.PortInfo
import ua.lars.netguard.scan.SnmpInfo
import ua.lars.netguard.scan.UpnpInfo

data class Fingerprint(
    val type: DeviceType,
    val vendor: String?,
    val model: String?,
    val firmware: String?,
    val cveKeyword: String?,
    val evidence: List<String>
)

/** Зібрані під час проб дані по одному хосту. */
class ProbeData(
    val ports: List<PortInfo>,
    val httpBanners: List<HttpBanner>,
    val rtspServer: String?,
    val hostname: String?,
    val upnp: UpnpInfo? = null,
    val snmp: SnmpInfo? = null,
    val deviceInfo: DeviceInfo? = null
) {
    val portSet: Set<Int> = ports.map { it.port }.toSet()

    val haystack: String = buildString {
        httpBanners.forEach {
            append(it.server).append(' ')
            append(it.title).append(' ')
            append(it.authRealm).append(' ')
            append(it.certSubject).append(' ')
            append(it.bodySnippet).append(' ')
        }
        append(rtspServer).append(' ')
        append(hostname).append(' ')
        upnp?.let {
            append(it.server).append(' ')
            append(it.manufacturer).append(' ')
            append(it.modelName).append(' ')
            append(it.modelNumber).append(' ')
            append(it.friendlyName).append(' ')
            append(it.deviceType).append(' ')
        }
        snmp?.let {
            append(it.sysDescr).append(' ')
            append(it.sysName).append(' ')
        }
        deviceInfo?.let {
            append(it.manufacturer).append(' ')
            append(it.model).append(' ')
        }
    }.lowercase()
}

/** Одна сигнатура вендора/типу. */
private data class Sig(
    val keys: List<String>,
    val type: DeviceType,
    val vendor: String,
    val cve: String?,
    val ports: List<Int> = emptyList(),
    val fw: Regex? = null,
    val model: String? = null
)

object Fingerprinter {

    private val versionGeneric =
        Regex("v(?:er(?:sion)?)?[ ._]?([0-9]+\\.[0-9]+(?:\\.[0-9]+){0,2})", RegexOption.IGNORE_CASE)
    private val bareVersion = Regex("([0-9]+\\.[0-9]+(?:\\.[0-9]+){0,3})")

    // --- БАЗА СИГНАТУР (топ-вендори по категоріях) ---
    private val SIGS: List<Sig> = listOf(
        // РОУТЕРИ / ШЛЮЗИ / ФАЄРВОЛИ
        Sig(listOf("mikrotik", "routeros"), DeviceType.ROUTER, "MikroTik", "mikrotik routeros",
            ports = listOf(8291, 8728), model = "RouterOS",
            fw = Regex("routeros\\s+v?([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)", RegexOption.IGNORE_CASE)),
        Sig(listOf("unifi", "ubiquiti", "ubnt", "edgeos", "edgerouter", "udm"), DeviceType.ROUTER, "Ubiquiti", "ubiquiti"),
        Sig(listOf("keenetic", "ndms", "ndm"), DeviceType.ROUTER, "Keenetic", "keenetic"),
        Sig(listOf("tp-link", "tplink", "archer", "router webserver"), DeviceType.ROUTER, "TP-Link", "tp-link"),
        Sig(listOf("asuswrt", "asus", "rt-ac", "rt-ax"), DeviceType.ROUTER, "ASUS", "asus router"),
        Sig(listOf("netgear", "nighthawk", "orbi"), DeviceType.ROUTER, "Netgear", "netgear"),
        Sig(listOf("d-link", "dlink", "dir-"), DeviceType.ROUTER, "D-Link", "d-link"),
        Sig(listOf("zyxel"), DeviceType.ROUTER, "Zyxel", "zyxel"),
        Sig(listOf("tenda"), DeviceType.ROUTER, "Tenda", "tenda"),
        Sig(listOf("mercusys"), DeviceType.ROUTER, "Mercusys", "mercusys"),
        Sig(listOf("cudy"), DeviceType.ROUTER, "Cudy", "cudy"),
        Sig(listOf("huawei", "echolife", "hg8"), DeviceType.ROUTER, "Huawei", "huawei router"),
        Sig(listOf("fortigate", "fortinet"), DeviceType.ROUTER, "Fortinet", "fortinet fortigate"),
        Sig(listOf("mikrotik switch", "swos"), DeviceType.SWITCH, "MikroTik", "mikrotik swos"),

        // КОМУТАТОРИ
        Sig(listOf("catalyst", "cisco ios", "cisco nx", "nexus"), DeviceType.SWITCH, "Cisco", "cisco ios"),
        Sig(listOf("procurve", "aruba", "hpe"), DeviceType.SWITCH, "HPE / Aruba", "aruba"),
        Sig(listOf("juniper", "junos"), DeviceType.SWITCH, "Juniper", "juniper junos"),

        // КАМЕРИ / NVR
        Sig(listOf("hikvision", "app-webs", "dnvrs-webs", "hipcam", "doc/page/login", "webcomponents"),
            DeviceType.CAMERA, "Hikvision", "hikvision",
            fw = Regex("v([0-9]+\\.[0-9]+\\.[0-9]+)", RegexOption.IGNORE_CASE)),
        Sig(listOf("dahua", "webrh", "dahua rtsp"), DeviceType.CAMERA, "Dahua", "dahua", ports = listOf(37777)),
        Sig(listOf("axis"), DeviceType.CAMERA, "Axis", "axis communications"),
        Sig(listOf("uniview", "unv "), DeviceType.CAMERA, "Uniview", "uniview"),
        Sig(listOf("reolink"), DeviceType.CAMERA, "Reolink", "reolink"),
        Sig(listOf("hanwha", "wisenet", "samsung techwin"), DeviceType.CAMERA, "Hanwha", "hanwha wisenet"),
        Sig(listOf("vivotek"), DeviceType.CAMERA, "Vivotek", "vivotek"),
        Sig(listOf("amcrest"), DeviceType.CAMERA, "Amcrest", "amcrest"),
        Sig(listOf("ezviz"), DeviceType.CAMERA, "EZVIZ", "ezviz"),
        Sig(listOf("foscam"), DeviceType.CAMERA, "Foscam", "foscam"),
        Sig(listOf("tapo", "vigi"), DeviceType.CAMERA, "TP-Link", "tp-link tapo"),
        Sig(listOf("bosch"), DeviceType.CAMERA, "Bosch", "bosch security"),
        Sig(listOf("dvrdvs"), DeviceType.CAMERA, "DVR", null, ports = listOf(34567)),

        // ПРИНТЕРИ / МФУ
        Sig(listOf("jetdirect", "laserjet", "officejet", "deskjet", "hp-", "hewlett"), DeviceType.PRINTER, "HP", "hp printer"),
        Sig(listOf("canon"), DeviceType.PRINTER, "Canon", "canon printer"),
        Sig(listOf("epson"), DeviceType.PRINTER, "Epson", "epson printer"),
        Sig(listOf("brother"), DeviceType.PRINTER, "Brother", "brother printer"),
        Sig(listOf("kyocera"), DeviceType.PRINTER, "Kyocera", "kyocera printer"),
        Sig(listOf("xerox"), DeviceType.PRINTER, "Xerox", "xerox printer"),
        Sig(listOf("ricoh"), DeviceType.PRINTER, "Ricoh", "ricoh printer"),
        Sig(listOf("lexmark"), DeviceType.PRINTER, "Lexmark", "lexmark printer"),
        Sig(listOf("pantum"), DeviceType.PRINTER, "Pantum", "pantum printer"),
        Sig(listOf("bizhub", "konica", "minolta"), DeviceType.PRINTER, "Konica Minolta", "konica minolta"),

        // ТВ / МЕДІА
        Sig(listOf("tizen", "samsung tv", "samsungtv"), DeviceType.TV, "Samsung", "samsung tv"),
        Sig(listOf("webos", "lg smart", "lg tv"), DeviceType.TV, "LG", "lg webos"),
        Sig(listOf("bravia", "sony"), DeviceType.TV, "Sony", "sony bravia"),
        Sig(listOf("philips tv", "philips"), DeviceType.TV, "Philips", "philips tv"),
        Sig(listOf("tcl"), DeviceType.TV, "TCL", "tcl tv"),
        Sig(listOf("hisense", "vidaa"), DeviceType.TV, "Hisense", "hisense tv"),
        Sig(listOf("vizio"), DeviceType.TV, "Vizio", "vizio"),
        Sig(listOf("mibox", "mi tv", "xiaomi"), DeviceType.TV, "Xiaomi", "xiaomi"),
        Sig(listOf("panasonic"), DeviceType.TV, "Panasonic", "panasonic tv"),
        Sig(listOf("roku"), DeviceType.TV, "Roku", "roku"),
        Sig(listOf("chromecast", "google cast"), DeviceType.TV, "Google", "google chromecast"),
        Sig(listOf("appletv", "apple tv"), DeviceType.TV, "Apple", "apple tv"),
        Sig(listOf("fire tv", "aftt", "amazon"), DeviceType.TV, "Amazon", "amazon fire tv"),
        Sig(listOf("enigma2", "vuplus", "vu+", "openatv", "dreambox"), DeviceType.TV, "Enigma2", "enigma2"),

        // NAS
        Sig(listOf("synology", "diskstation", "dsm"), DeviceType.NAS, "Synology", "synology dsm"),
        Sig(listOf("qnap", "qts"), DeviceType.NAS, "QNAP", "qnap qts"),
        Sig(listOf("asustor"), DeviceType.NAS, "Asustor", "asustor"),
        Sig(listOf("terramaster"), DeviceType.NAS, "TerraMaster", "terramaster"),
        Sig(listOf("mycloud", "western digital"), DeviceType.NAS, "WD", "wd mycloud")
    )

    fun identify(p: ProbeData, isGateway: Boolean): Fingerprint {
        val h = p.haystack
        val ev = buildEvidence(p)

        val upnpVendor = p.upnp?.manufacturer?.takeIf { it.isNotBlank() }
        val upnpModel = p.upnp?.let { u ->
            val mn = u.modelName?.takeIf { it.isNotBlank() }
            val num = u.modelNumber?.takeIf { it.isNotBlank() && !it.equals(mn, true) }
            listOfNotNull(mn, num).joinToString(" ").ifBlank { null }
        }

        fun firmware(vendorRe: Regex?): String? {
            vendorRe?.find(h)?.groupValues?.getOrNull(1)?.let { return it }
            // довіряємо лише SNMP sysDescr і UPnP modelNumber для «голих» версій
            listOfNotNull(p.snmp?.sysDescr, p.upnp?.modelNumber).forEach { s ->
                val low = s.lowercase()
                versionGeneric.find(low)?.groupValues?.getOrNull(1)?.let { return it }
                bareVersion.find(s)?.groupValues?.getOrNull(1)?.let { return it }
            }
            // у банерах — лише з явним маркером версії
            return versionGeneric.find(h)?.groupValues?.getOrNull(1)
        }

        // 1) Пошук за сигнатурами (ключові слова або характерні порти)
        val sig = SIGS.firstOrNull { s ->
            s.keys.any { h.contains(it) } || s.ports.any { it in p.portSet }
        }
        if (sig != null) {
            var type = sig.type
            // уточнення: роутер із ознаками комутатора
            if (type == DeviceType.ROUTER && (h.contains("switch") || h.contains("swos"))) type = DeviceType.SWITCH
            val model = upnpModel ?: sig.model ?: modelFromSnmp(p)
            return Fingerprint(type, sig.vendor, model, firmware(sig.fw), sig.cve, ev)
        }

        // 2) Якщо сигнатур нема, але є UPnP-виробник — беремо його
        if (upnpVendor != null) {
            val type = typeFromUpnp(p.upnp?.deviceType, p.portSet, isGateway)
            return Fingerprint(type, upnpVendor, upnpModel, firmware(null), cveForVendor(upnpVendor), ev)
        }

        // 3) Загальні висновки за портами/сервісами
        if (p.rtspServer != null || 554 in p.portSet || 8000 in p.portSet || 34567 in p.portSet) {
            return Fingerprint(DeviceType.CAMERA, p.rtspServer?.takeIf { it.isNotBlank() }, upnpModel, firmware(null), null, ev)
        }
        if (9100 in p.portSet || 515 in p.portSet || 631 in p.portSet) {
            return Fingerprint(DeviceType.PRINTER, null, upnpModel, firmware(null), null, ev)
        }
        if (isGateway && p.httpBanners.isNotEmpty()) {
            return Fingerprint(DeviceType.ROUTER, null, upnpModel, firmware(null), null, ev)
        }
        if (p.snmp?.sysDescr?.contains("switch", true) == true) {
            return Fingerprint(DeviceType.SWITCH, null, modelFromSnmp(p), firmware(null), null, ev)
        }
        if (445 in p.portSet || 139 in p.portSet) {
            return Fingerprint(DeviceType.SERVER, null, upnpModel, firmware(null), null, ev)
        }
        if (p.httpBanners.isNotEmpty() || 22 in p.portSet) {
            return Fingerprint(DeviceType.SERVER, null, upnpModel, firmware(null), null, ev)
        }
        return Fingerprint(DeviceType.UNKNOWN, upnpVendor, upnpModel, null, null, ev)
    }

    private fun typeFromUpnp(deviceType: String?, ports: Set<Int>, isGateway: Boolean): DeviceType {
        val d = deviceType?.lowercase().orEmpty()
        return when {
            d.contains("mediarenderer") || d.contains("tv") -> DeviceType.TV
            d.contains("printer") || 9100 in ports -> DeviceType.PRINTER
            d.contains("camera") || 554 in ports -> DeviceType.CAMERA
            d.contains("internetgatewaydevice") || isGateway -> DeviceType.ROUTER
            d.contains("basic") -> DeviceType.IOT
            else -> DeviceType.IOT
        }
    }

    private fun modelFromSnmp(p: ProbeData): String? {
        val s = p.snmp?.sysDescr?.trim()?.takeIf { it.isNotBlank() } ?: return null
        // беремо перший рядок, обрізаємо до розумної довжини
        return s.lineSequence().firstOrNull()?.trim()?.take(60)
    }

    private fun cveForVendor(vendor: String): String? =
        SIGS.firstOrNull { it.vendor.equals(vendor, true) }?.cve ?: vendor.lowercase()

    private fun buildEvidence(p: ProbeData): List<String> {
        val ev = mutableListOf<String>()
        p.httpBanners.forEach { b ->
            b.server?.let { ev.add("HTTP :${b.port} Server: $it") }
            b.authRealm?.let { ev.add("HTTP :${b.port} realm: $it") }
            b.title?.let { if (it.isNotBlank()) ev.add("HTTP :${b.port} title: ${it.take(80)}") }
        }
        p.rtspServer?.let { ev.add("RTSP Server: $it") }
        p.upnp?.let { u ->
            listOfNotNull(
                u.manufacturer?.let { "UPnP виробник: $it" },
                u.modelName?.let { "UPnP модель: $it" },
                u.modelNumber?.let { "UPnP номер: $it" },
                u.friendlyName?.let { "UPnP ім'я: $it" }
            ).forEach { ev.add(it) }
        }
        p.snmp?.sysDescr?.let { ev.add("SNMP sysDescr: ${it.take(120)}") }
        p.snmp?.sysName?.let { ev.add("SNMP sysName: $it") }
        p.deviceInfo?.let { d ->
            ev.add("${d.source}: ${listOfNotNull(d.manufacturer, d.model, d.firmware?.let { "fw $it" }).joinToString(" ")}")
        }
        return ev
    }
}
