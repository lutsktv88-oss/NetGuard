package ua.lars.netguard.fingerprint

import ua.lars.netguard.data.DeviceType
import ua.lars.netguard.data.PortInfo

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
    val hostname: String?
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
    }.lowercase()
}

object Fingerprinter {

    private val versionGeneric = Regex("v(?:er(?:sion)?)?[ ._]?([0-9]+\\.[0-9]+(?:\\.[0-9]+){0,2})", RegexOption.IGNORE_CASE)

    fun identify(p: ProbeData, isGateway: Boolean): Fingerprint {
        val h = p.haystack
        val ev = mutableListOf<String>()
        p.httpBanners.forEach { b ->
            b.server?.let { ev.add("HTTP :${b.port} Server: $it") }
            b.authRealm?.let { ev.add("HTTP :${b.port} realm: $it") }
            b.title?.let { if (it.isNotBlank()) ev.add("HTTP :${b.port} title: $it") }
        }
        p.rtspServer?.let { ev.add("RTSP Server: $it") }

        fun fw(custom: Regex? = null): String? =
            (custom ?: versionGeneric).find(h)?.groupValues?.getOrNull(1)

        // --- РОУТЕРИ ---
        if (h.contains("mikrotik") || h.contains("routeros") || 8291 in p.portSet || 8728 in p.portSet) {
            return Fingerprint(DeviceType.ROUTER, "MikroTik", "RouterOS",
                fw(Regex("routeros\\s*v?([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)", RegexOption.IGNORE_CASE)),
                "mikrotik routeros", ev)
        }
        if (h.contains("keenetic") || h.contains("ndms") || h.contains("zyxel keenetic")) {
            return Fingerprint(DeviceType.ROUTER, "Keenetic", null, fw(), "keenetic", ev)
        }
        if (h.contains("unifi") || h.contains("ubnt") || h.contains("ubiquiti")) {
            val model = when {
                h.contains("udm") -> "UniFi Dream Machine"
                h.contains("usg") -> "UniFi Security Gateway"
                else -> "UniFi"
            }
            return Fingerprint(DeviceType.ROUTER, "Ubiquiti", model, fw(), "ubiquiti unifi", ev)
        }
        if (h.contains("tp-link") || h.contains("tplink") || h.contains("router webserver") || h.contains("archer")) {
            val model = Regex("archer[ _-]?([a-z0-9]+)", RegexOption.IGNORE_CASE).find(h)?.value
            return Fingerprint(DeviceType.ROUTER, "TP-Link", model, fw(), "tp-link", ev)
        }

        // --- КАМЕРИ / DVR ---
        if (h.contains("hikvision") || h.contains("app-webs") || h.contains("dnvrs-webs") ||
            h.contains("hipcam") || 8000 in p.portSet && (h.contains("doc/page/login") || h.contains("webcomponents"))
        ) {
            return Fingerprint(DeviceType.CAMERA, "Hikvision", null,
                fw(Regex("v([0-9]+\\.[0-9]+\\.[0-9]+)", RegexOption.IGNORE_CASE)), "hikvision", ev)
        }
        if (h.contains("dahua") || 37777 in p.portSet || h.contains("webrh") || h.contains("boa/")) {
            return Fingerprint(DeviceType.CAMERA, "Dahua", null, fw(), "dahua", ev)
        }
        if (h.contains("axis")) {
            return Fingerprint(DeviceType.CAMERA, "Axis", null, fw(), "axis communications", ev)
        }
        if (h.contains("dvrdvs") || 34567 in p.portSet || p.rtspServer != null ||
            554 in p.portSet || 8000 in p.portSet
        ) {
            return Fingerprint(DeviceType.CAMERA, p.rtspServer?.takeIf { it.isNotBlank() }, null, fw(), null, ev)
        }

        // --- ПРИНТЕРИ ---
        val printerPort = 9100 in p.portSet || 515 in p.portSet || 631 in p.portSet
        val printerVendor = listOf(
            "hp" to "hp", "hewlett" to "hp", "jetdirect" to "hp",
            "canon" to "canon", "epson" to "epson", "brother" to "brother",
            "kyocera" to "kyocera", "xerox" to "xerox", "ricoh" to "ricoh",
            "lexmark" to "lexmark", "samsung" to "samsung"
        ).firstOrNull { h.contains(it.first) }?.second
        if (printerPort || printerVendor != null) {
            return Fingerprint(DeviceType.PRINTER, printerVendor?.replaceFirstChar { it.uppercase() },
                null, fw(), printerVendor?.let { "$it printer" }, ev)
        }

        // --- NAS ---
        if (h.contains("synology") || h.contains("diskstation") || (5000 in p.portSet && h.contains("dsm"))) {
            return Fingerprint(DeviceType.NAS, "Synology", null, fw(), "synology dsm", ev)
        }
        if (h.contains("qnap") || h.contains("qts")) {
            return Fingerprint(DeviceType.NAS, "QNAP", null, fw(), "qnap qts", ev)
        }

        // --- ЗАГАЛЬНІ ВИСНОВКИ ---
        if (isGateway && p.httpBanners.isNotEmpty()) {
            return Fingerprint(DeviceType.ROUTER, null, null, fw(), null, ev)
        }
        if (445 in p.portSet || 139 in p.portSet) {
            return Fingerprint(DeviceType.SERVER, null, null, fw(), null, ev)
        }
        if (p.httpBanners.isNotEmpty() || 22 in p.portSet) {
            return Fingerprint(DeviceType.SERVER, null, null, fw(), null, ev)
        }
        return Fingerprint(DeviceType.UNKNOWN, null, null, null, null, ev)
    }
}
