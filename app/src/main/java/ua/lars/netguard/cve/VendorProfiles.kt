package ua.lars.netguard.cve

import ua.lars.netguard.data.DeviceType

/** Як шукати CVE в NVD: за CPE (точно) чи за ключовим словом (запасний варіант). */
sealed interface NvdQuery {
    val key: String

    /** virtualMatchString, напр. cpe:2.3:*:hikvision або cpe:2.3:o:apple:tvos */
    data class Cpe(val match: String) : NvdQuery {
        override val key: String get() = "cpe|$match"
    }

    data class Keyword(val words: String) : NvdQuery {
        override val key: String get() = "kw|${words.lowercase()}"
    }
}

/**
 * Профіль вендора для звірки CVE.
 * [cpeVendors] — як вендор називається в CPE-словнику NVD.
 * [productFilter] — для великих вендорів (Samsung, HP, ASUS…) лишає лише продукти
 * потрібної категорії, щоб CVE телефонів/ноутбуків не потрапляли на телевізор/роутер.
 */
data class VendorProfile(
    val id: String,
    val cpeVendors: Set<String>,
    val queries: List<NvdQuery>,
    val productFilter: Regex? = null,
    val fallbackKeyword: String? = null
)

object VendorProfiles {

    private fun cpeV(vararg v: String) = v.map { NvdQuery.Cpe("cpe:2.3:*:$it") }
    private fun re(s: String) = Regex(s, RegexOption.IGNORE_CASE)

    private val ROUTER_TPLINK = re("archer|tl-|deco|^er\\d|^re\\d|^mr\\d|^ax\\d|^ex\\d|^c\\d+_|omada|^td-|^tx-|^xx|^eap|^sg\\d|^tl_")
    private val CAM_TPLINK = re("tapo|vigi|^nc\\d|^c\\d{3}|kasa|^kc\\d")

    /** Профіль за назвою вендора (як її повертає фінгерпринт) + тип пристрою. */
    fun forDevice(vendor: String?, type: DeviceType): VendorProfile? {
        val v = vendor?.lowercase()?.trim().orEmpty()
        if (v.isBlank()) return null
        return when {
            // ---- Роутери / мережеве
            v.contains("mikrotik") -> VendorProfile("mikrotik", setOf("mikrotik"), cpeV("mikrotik"))
            v.contains("ubiquiti") || v.contains("ubnt") || v == "ui" ->
                VendorProfile("ubiquiti", setOf("ui", "ubiquiti", "ubnt"), cpeV("ui", "ubiquiti"))
            v.contains("keenetic") -> VendorProfile("keenetic", setOf("keenetic"), cpeV("keenetic"), fallbackKeyword = "keenetic")
            v.contains("tp-link") || v.contains("tplink") ->
                if (type == DeviceType.CAMERA)
                    VendorProfile("tplink-cam", setOf("tp-link", "tp-link_systems"), cpeV("tp-link"), CAM_TPLINK)
                else
                    VendorProfile("tplink-net", setOf("tp-link", "tp-link_systems"), cpeV("tp-link"), ROUTER_TPLINK)
            v.contains("mercusys") -> VendorProfile("mercusys", setOf("mercusys"), cpeV("mercusys"), fallbackKeyword = "mercusys")
            v.contains("asus") -> VendorProfile(
                "asus-net", setOf("asus"), cpeV("asus"),
                re("^(rt|gt|dsl|tuf|zenwifi|lyra|rp|xt|xd|et|bt|ex|4g|gs|pl|ac|ax|rog_rapture|blue_cave|asuswrt)[-_]?|asuswrt|router|aimesh")
            )
            v.contains("netgear") -> VendorProfile(
                "netgear", setOf("netgear"), cpeV("netgear"),
                if (type == DeviceType.SWITCH) re("^gs|^ms|^xs|^fs|^jgs|switch") else null
            )
            v.contains("d-link") || v.contains("dlink") -> VendorProfile(
                "dlink", setOf("dlink", "d-link"), cpeV("dlink"),
                when (type) {
                    DeviceType.CAMERA -> re("^dcs|^dnr|camera")
                    DeviceType.SWITCH -> re("^dgs|^des|^dxs|switch")
                    DeviceType.NAS -> re("^dns|sharecenter")
                    else -> null
                }
            )
            v.contains("zyxel") -> VendorProfile("zyxel", setOf("zyxel"), cpeV("zyxel"))
            v.contains("tenda") -> VendorProfile("tenda", setOf("tenda", "tendacn"), cpeV("tenda", "tendacn"))
            v.contains("cudy") -> VendorProfile("cudy", setOf("cudy"), cpeV("cudy"), fallbackKeyword = "cudy router")
            v.contains("huawei") -> VendorProfile(
                "huawei-net", setOf("huawei"), listOf(NvdQuery.Keyword("huawei router")),
                re("^hg|^ws\\d|^ax\\d|^b\\d{3}|^e\\d{4}|echolife|router|^ar\\d|^s\\d{4}|^ne\\d|^ont|^ma5|^eg\\d|^hn\\d")
            )
            v.contains("fortinet") || v.contains("fortigate") ->
                VendorProfile("fortinet", setOf("fortinet"), listOf(NvdQuery.Cpe("cpe:2.3:o:fortinet:fortios")))
            v.contains("cisco") -> VendorProfile(
                "cisco-ios", setOf("cisco"),
                listOf(NvdQuery.Cpe("cpe:2.3:o:cisco:ios"), NvdQuery.Cpe("cpe:2.3:o:cisco:ios_xe"))
            )
            v.contains("aruba") || v.contains("hpe") -> VendorProfile(
                "aruba", setOf("arubanetworks", "hpe", "hp"), cpeV("arubanetworks"),
                fallbackKeyword = "aruba switch"
            )
            v.contains("juniper") -> VendorProfile("juniper", setOf("juniper"), listOf(NvdQuery.Cpe("cpe:2.3:o:juniper:junos")))

            // ---- Камери / NVR
            v.contains("hikvision") -> VendorProfile("hikvision", setOf("hikvision"), cpeV("hikvision"))
            v.contains("dahua") -> VendorProfile("dahua", setOf("dahuasecurity", "dahua"), cpeV("dahuasecurity", "dahua"))
            v.contains("axis") -> VendorProfile("axis", setOf("axis"), cpeV("axis"))
            v.contains("uniview") -> VendorProfile("uniview", setOf("uniview"), cpeV("uniview"), fallbackKeyword = "uniview")
            v.contains("reolink") -> VendorProfile("reolink", setOf("reolink"), cpeV("reolink"))
            v.contains("hanwha") || v.contains("wisenet") -> VendorProfile(
                "hanwha", setOf("hanwhavision", "hanwha", "hanwha-security", "samsung"), cpeV("hanwhavision", "hanwha-security"),
                fallbackKeyword = "hanwha wisenet"
            )
            v.contains("vivotek") -> VendorProfile("vivotek", setOf("vivotek"), cpeV("vivotek"))
            v.contains("amcrest") -> VendorProfile("amcrest", setOf("amcrest"), cpeV("amcrest"))
            v.contains("ezviz") -> VendorProfile("ezviz", setOf("ezviz", "hikvision"), cpeV("ezviz"))
            v.contains("foscam") -> VendorProfile("foscam", setOf("foscam"), cpeV("foscam"))
            v.contains("bosch") -> VendorProfile(
                "bosch-video", setOf("bosch", "boschsecurity"), cpeV("bosch", "boschsecurity"),
                re("camera|dinion|flexidome|autodome|mic|cpp|video|divar|vrm|bvms|ip_\\d|nbn|nde|ndi|vip")
            )

            // ---- Принтери
            v == "hp" || v.contains("hewlett") -> VendorProfile(
                "hp-print", setOf("hp"), listOf(NvdQuery.Keyword("HP printer"), NvdQuery.Keyword("HP LaserJet")),
                re("jet|print|futuresmart|mfp|designjet|pagewide|smart_tank|neverstop|color_laser|laser_\\d|scanjet|digital_sender")
            )
            v.contains("canon") -> VendorProfile(
                "canon-print", setOf("canon"), cpeV("canon"),
                re("lbp|^mf|imagerunner|imageclass|pixma|maxify|i-sensys|satera|printer|^g\\d{3,4}|^tr\\d|^ts\\d|^gx\\d|^ix\\d|imageprograf|selphy")
            )
            v.contains("epson") -> VendorProfile("epson", setOf("epson", "seiko_epson"), cpeV("epson", "seiko_epson"))
            v.contains("brother") -> VendorProfile("brother", setOf("brother"), cpeV("brother"))
            v.contains("kyocera") -> VendorProfile("kyocera", setOf("kyocera", "kyoceradocumentsolutions"), cpeV("kyocera", "kyoceradocumentsolutions"))
            v.contains("xerox") -> VendorProfile("xerox", setOf("xerox"), cpeV("xerox"))
            v.contains("ricoh") -> VendorProfile("ricoh", setOf("ricoh"), cpeV("ricoh"))
            v.contains("lexmark") -> VendorProfile("lexmark", setOf("lexmark"), cpeV("lexmark"))
            v.contains("pantum") -> VendorProfile("pantum", setOf("pantum"), cpeV("pantum"), fallbackKeyword = "pantum printer")
            v.contains("konica") || v.contains("minolta") ->
                VendorProfile("konica", setOf("konicaminolta"), cpeV("konicaminolta"), fallbackKeyword = "konica minolta bizhub")

            // ---- ТБ / медіа
            v.contains("samsung") -> VendorProfile(
                "samsung-tv", setOf("samsung"), listOf(NvdQuery.Cpe("cpe:2.3:o:samsung:tizen")),
                re("tizen|tv|smart_hub|_tv"), fallbackKeyword = "samsung smart tv"
            )
            v == "lg" || v.contains("lg electronics") || v.contains("webos") -> VendorProfile(
                "lg-tv", setOf("lg", "lge"), listOf(NvdQuery.Cpe("cpe:2.3:o:lg:webos")),
                re("webos|tv"), fallbackKeyword = "lg webos tv"
            )
            v.contains("sony") -> VendorProfile("sony-tv", setOf("sony"), listOf(NvdQuery.Keyword("sony bravia")), re("bravia|tv"))
            v.contains("philips") -> VendorProfile("philips-tv", setOf("philips"), listOf(NvdQuery.Keyword("philips smart tv")), re("tv"))
            v == "tcl" -> VendorProfile("tcl-tv", setOf("tcl", "tcl_communication"), listOf(NvdQuery.Keyword("TCL TV")), re("tv|android"))
            v.contains("hisense") -> VendorProfile("hisense", setOf("hisense"), cpeV("hisense"), re("tv|vidaa"))
            v.contains("vizio") -> VendorProfile("vizio", setOf("vizio"), cpeV("vizio"))
            v.contains("xiaomi") || v == "mi" -> VendorProfile(
                "xiaomi", setOf("mi", "xiaomi"), cpeV("mi", "xiaomi"),
                if (type == DeviceType.TV) re("tv|box|stick") else re("router|^r\\d|^ax\\d|^ac\\d|_r\\d|^be\\d|mesh|tv|box|camera|^mjsxj|^xiaofang")
            )
            v.contains("panasonic") -> VendorProfile("panasonic-tv", setOf("panasonic"), listOf(NvdQuery.Keyword("panasonic tv")), re("tv|viera"))
            v.contains("roku") -> VendorProfile("roku", setOf("roku"), cpeV("roku"))
            v.contains("google") || v.contains("chromecast") ->
                VendorProfile("chromecast", setOf("google"), listOf(NvdQuery.Keyword("chromecast")), re("chromecast|google_tv|cast"))
            v.contains("apple") -> VendorProfile("apple-tv", setOf("apple"), listOf(NvdQuery.Cpe("cpe:2.3:o:apple:tvos")), re("tvos"))
            v.contains("amazon") ->
                VendorProfile("firetv", setOf("amazon"), listOf(NvdQuery.Keyword("fire tv")), re("fire|tv"))
            v.contains("enigma2") || v.contains("vu+") || v.contains("openatv") ->
                VendorProfile("enigma2", emptySet(), listOf(NvdQuery.Keyword("enigma2")), fallbackKeyword = "openwebif")

            // ---- NAS
            v.contains("synology") -> VendorProfile("synology", setOf("synology"), cpeV("synology"))
            v.contains("qnap") -> VendorProfile("qnap", setOf("qnap"), cpeV("qnap"))
            v.contains("asustor") -> VendorProfile("asustor", setOf("asustor"), cpeV("asustor"))
            v.contains("terramaster") -> VendorProfile("terramaster", setOf("terra-master", "terramaster"), cpeV("terra-master"))
            v == "wd" || v.contains("western digital") -> VendorProfile(
                "wd", setOf("westerndigital", "wdc"), cpeV("westerndigital"), re("my_cloud|mycloud|wd")
            )

            // ---- Невідомий вендор (наприклад, з UPnP): шукаємо за словом
            else -> {
                val word = v.replace(Regex("[^a-z0-9 ]"), " ").split(' ').firstOrNull { it.length >= 3 }
                    ?: return null
                VendorProfile("kw-$word", setOf(word), listOf(NvdQuery.Keyword(word)))
            }
        }
    }
}
