package ua.lars.netguard.data

import java.io.BufferedReader

/** Робота з MAC-адресами. */
object Mac {
    /** Локальна IPv6-адреса виду fe80::xxxx:xxff:fexx:xxxx побудована з MAC — дістаємо його назад. */
    fun fromLinkLocal(a: ByteArray): String? {
        if (a.size != 16 || a[0] != 0xfe.toByte() || (a[1].toInt() and 0xc0) != 0x80) return null
        if (a[11] != 0xff.toByte() || a[12] != 0xfe.toByte()) return null
        val m = intArrayOf(a[8].toInt() xor 2, a[9].toInt(), a[10].toInt(), a[13].toInt(), a[14].toInt(), a[15].toInt())
        return m.joinToString(":") { "%02X".format(it and 0xff) }
    }

    /** Телефони для приватності беруть випадковий MAC — за ним вендора не визначити. */
    fun isRandom(mac: String): Boolean = mac.take(2).toInt(16) and 2 != 0
}

/** База IEEE: перші 3 байти MAC → виробник. Рядки файлу: «AABBCC<tab>Назва». */
class OuiDb(source: BufferedReader) {
    private val map = HashMap<String, String>(60_000)

    init {
        source.useLines { lines -> lines.forEach { if (it.length > 7) map[it.substring(0, 6)] = it.substring(7) } }
    }

    fun vendor(mac: String): String? =
        if (Mac.isRandom(mac)) null else map[mac.replace(":", "").take(6).uppercase()]
}

data class VendorHints(
    val names: List<String> = emptyList(),
    val services: Set<String> = emptySet(),
    /** Сервіси, які пристрій шукав у мережі. */
    val asked: Set<String> = emptySet(),
    /** Рядки User-Agent. */
    val agents: Set<String> = emptySet(),
    val macVendor: String? = null,
    val upnpVendor: String? = null,
    /** Відкритий службовий порт iOS (62078). */
    val iosPort: Boolean = false
)

object VendorGuess {

    data class Result(
        val vendor: String,
        val model: String?,
        /** true — пристрій сам назвав модель або це видно з MAC; false — непряма ознака. */
        val sure: Boolean,
        val reason: String,
        val phone: Boolean
    )

    private fun ci(p: String) = Regex(p, RegexOption.IGNORE_CASE)

    /** Заводські коди моделей телефонів, як вони пишуться в User-Agent. */
    private val codes: List<Pair<Regex, String>> = listOf(
        ci("^SM-[A-Z]\\d{3}") to "Samsung",
        ci("^(Redmi|POCO|Mi |Xiaomi)") to "Xiaomi",
        Regex("^(M\\d{4}[A-Z]\\d+[A-Z]*|2\\d{5,9}[A-Z]{1,4}\\d?[A-Z]*|2\\d{3}[A-Z0-9]{5,8})$") to "Xiaomi",
        ci("^Pixel") to "Google",
        ci("^RMX\\d") to "Realme",
        ci("^CPH\\d") to "OPPO / OnePlus",
        ci("^(ONEPLUS|KB20|LE21|IN20)") to "OnePlus",
        ci("^(moto|XT\\d{4})") to "Motorola",
        ci("^TECNO") to "TECNO",
        ci("^Infinix") to "Infinix",
        ci("^(Nokia|TA-\\d)") to "Nokia",
        ci("^V\\d{4}[A-Z]?$") to "vivo",
        ci("^[A-Z]{3}-(LX|L\\d|AL|NX|N\\d)") to "Huawei / Honor",
        ci("^AFT") to "Amazon"
    )

    private val nameRules: List<Pair<Regex, String>> = listOf(
        ci("unifi|ubiquiti|ubnt|(^|[-_ ])(udm|usw|uap|ucg|uxg)([-_ ]|$)") to "Ubiquiti",
        ci("openwrt") to "OpenWrt",
        ci("keenetic") to "Keenetic",
        ci("mikrotik|routeros") to "MikroTik",
        ci("galaxy|samsung|\\bsm-[a-z]\\d{3}") to "Samsung",
        // так Samsung за замовчуванням підписує телефони: «A52-користувача-Олена», «Olena-s-S21-FE»
        ci("(^|[-_ ])(a[0-7]\\d[es]?|s2\\d|s1\\d|m[1-5]\\d|z-?(flip|fold)\\d?|note(8|9|10|20))([-_ ]|$)") to "Samsung",
        ci("redmi|poco|xiaomi|(^|[-_ ])mi-?\\d") to "Xiaomi",
        ci("iphone|ipad|macbook|imac") to "Apple",
        ci("pixel") to "Google",
        ci("realme|^rmx\\d") to "Realme",
        ci("oneplus") to "OnePlus",
        ci("oppo|^cph\\d") to "OPPO",
        ci("honor") to "Honor",
        ci("huawei") to "Huawei",
        ci("motorola|(^|[-_ ])moto[-_ ]") to "Motorola",
        ci("tecno") to "TECNO",
        ci("infinix") to "Infinix",
        ci("nokia") to "Nokia",
        ci("(^|[-_ ])vivo") to "vivo"
    )

    private val serviceRules: List<Pair<Regex, String>> = listOf(
        ci("samsung|^_sec-") to "Samsung",
        ci("^_mi-connect|^_lyra|xiaomi") to "Xiaomi",
        ci("^_companion-link|^_apple-|^_rdlink|^_sleep-proxy") to "Apple",
        ci("huawei|^_hicar") to "Huawei",
        ci("oplus|heytap|oneplus") to "OPPO / OnePlus"
    )

    private val notPhones = ci("macbook|imac|laptop|desktop|book|unifi|ubiquiti|ubnt|udm|usw|uap|ucg|uxg|openwrt|keenetic|mikrotik|routeros")

    /** Дістає модель із User-Agent: «… (Linux; U; Android 14; uk_UA; SM-A525F Build/…)». */
    fun modelFromAgent(ua: String): String? {
        val inside = Regex("Android [\\d.]+;([^)]*)").find(ua)?.groupValues?.get(1) ?: return null
        return inside.split(';').map { it.substringBefore("Build/").trim() }
            .firstOrNull { it.length > 1 && !it.matches(Regex("[a-z]{2,3}([-_][A-Za-z]{2,4})*")) && it != "wv" && it != "U" }
    }

    fun vendorOfCode(model: String): String? = codes.firstOrNull { it.first.containsMatchIn(model) }?.second

    fun guess(h: VendorHints): Result? {
        for (ua in h.agents) {
            val model = modelFromAgent(ua)
            // «K» — заглушка, яку Chrome ставить замість моделі
            if (model != null && model != "K") {
                val v = vendorOfCode(model) ?: nameRules.firstOrNull { it.first.containsMatchIn(model) }?.second
                return Result(v ?: "Android", model, v != null, "Телефон сам назвав модель: $model", true)
            }
            if (ua.contains("SEC_HHP", true) || ua.contains("samsung", true))
                return Result("Samsung", null, true, "Підпис Samsung у запиті", true)
            if (ua.contains("iPhone") || ua.contains("CFNetwork"))
                return Result("Apple", null, true, "Підпис Apple у запиті", ua.contains("iPhone"))
        }
        if (h.iosPort) return Result("Apple", null, true, "Відкритий службовий порт iPhone / iPad", true)
        for (n in h.names) nameRules.firstOrNull { it.first.containsMatchIn(n) }?.let {
            return Result(it.second, null, false, "Ім'я пристрою: $n", !notPhones.containsMatchIn(n))
        }
        h.macVendor?.let { return Result(it, null, true, "Виробник мережевої карти за MAC", false) }
        h.upnpVendor?.let { return Result(it, null, true, "Назвав себе через UPnP", false) }
        for (s in h.services) serviceRules.firstOrNull { it.first.containsMatchIn(s) }?.let {
            return Result(it.second, null, true, "Фірмовий сервіс $s", false)
        }
        for (s in h.asked) serviceRules.firstOrNull { it.first.containsMatchIn(s) }?.let {
            return Result(it.second, null, false, "Шукав фірмовий сервіс $s", false)
        }
        return null
    }

    /**
     * Назва з оголошення Quick Share: байт прапорців, 16 службових байтів, далі довжина й ім'я.
     * Ім'я є лише тоді, коли телефон видимий для всіх.
     */
    fun quickShareName(n: String): String? = runCatching {
        val b = java.util.Base64.getUrlDecoder().decode(n.trimEnd('='))
        if (b.size < 19 || b[0].toInt() and 0x10 != 0) return@runCatching null
        val len = b[17].toInt() and 0xff
        if (len == 0 || 18 + len > b.size) null else String(b, 18, len, Charsets.UTF_8)
    }.getOrNull()
}
