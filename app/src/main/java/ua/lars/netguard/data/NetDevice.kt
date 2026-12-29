package ua.lars.netguard.data

/** Чим саме пристрій себе виявив. */
enum class SeenBy(val uaLabel: String) {
    PING("відповів на ping"),
    TCP("відповів на TCP"),
    SILENT("мовчить, але є в мережі (ARP)"),
    ANNOUNCED("сам оголосив себе (mDNS/UPnP)")
}

/** Що пристрій шукає, коли хоче щось вивести на телевізор. */
enum class TvSeek(val uaLabel: String) {
    YOUTUBE("YouTube на ТВ"),
    CAST("Google Cast"),
    DIAL("DIAL (YouTube / Netflix на ТВ)"),
    AIRPLAY("AirPlay"),
    REMOTE("пульт для ТВ"),
    DLNA("DLNA / медіаплеєр")
}

/** Зібране про одну адресу; з цього [DeviceGuess] робить висновок. */
data class NetFacts(
    val names: List<String> = emptyList(),
    val services: Set<String> = emptySet(),
    val txt: Map<String, String> = emptyMap(),
    val ports: Set<Int> = emptySet(),
    val upnpVendor: String? = null,
    val upnpModel: String? = null,
    val upnpType: String? = null,
    val upnpName: String? = null,
    val seeks: Set<TvSeek> = emptySet(),
    val isGateway: Boolean = false
)

data class NetDevice(
    val ip: String,
    val name: String? = null,
    val type: DeviceType = DeviceType.UNKNOWN,
    val model: String? = null,
    val mac: String? = null,
    val vendor: String? = null,
    /** false — вендора визначено лише за непрямою ознакою. */
    val vendorSure: Boolean = false,
    val seenBy: SeenBy,
    val reasons: List<String> = emptyList(),
    val seeks: Set<TvSeek> = emptySet(),
    val isGateway: Boolean = false,
    val isSelf: Boolean = false,
    val known: Boolean = false
) {
    /** Типове ім'я («Android») нічого не каже, тож показуємо модель, якщо її знаємо. */
    val title: String
        get() {
            val exact = model?.let { m -> if (vendor == null || m.startsWith(vendor, true)) m else "$vendor $m" }
            return if (name != null && DeviceGuess.isGeneric(name) && exact != null) exact
            else name ?: exact ?: vendor ?: type.uaLabel
        }
}

/** Подія «хтось шукає телевізор». */
data class SeekEvent(
    val ip: String,
    val seek: TvSeek,
    val firstAt: Long,
    val lastAt: Long,
    val count: Int = 1
)

object DeviceGuess {

    data class Result(val type: DeviceType, val name: String?, val model: String?, val reasons: List<String>)

    private val phoneWords = listOf(
        "iphone", "ipad", "android", "galaxy", "pixel", "redmi", "poco", "oneplus", "huawei-p",
        "honor", "realme", "oppo", "vivo", "motorola", "moto-", "nokia", "xiaomi-1", "xiaomi-m", "phone"
    )
    private val pcWords = listOf("desktop-", "laptop", "macbook", "imac", "mac-mini", "thinkpad", "-pc", "notebook")
    private val speakerWords = listOf("home", "nest", "mini", "audio", "speaker", "group")

    /** Samsung віддає ім'ям код моделі: SM-A525F, а телевізори — UE55…, QE65…. */
    private val samsungPhone = Regex("\\bsm-[agsnmfx]\\d{3}", RegexOption.IGNORE_CASE)

    fun guess(f: NetFacts): Result {
        val castName = f.txt["fn"]?.takeIf { it.isNotBlank() }
        val castModel = f.txt["md"]?.takeIf { it.isNotBlank() }
        val appleModel = (f.txt["model"] ?: f.txt["rpmd"])?.takeIf { it.isNotBlank() }
        val name = castName ?: f.upnpName ?: f.names.firstOrNull()
        val model = castModel ?: f.upnpModel ?: appleModel
        val words = (f.names + listOfNotNull(castName, f.upnpName, model)).joinToString(" ").lowercase()
        val why = ArrayList<String>()
        fun has(vararg s: String) = s.any { svc -> f.services.any { it.startsWith(svc) } }
        fun done(t: DeviceType, reason: String): Result {
            why.add(0, reason)
            if (f.names.isNotEmpty()) why.add("Імена: ${f.names.joinToString(", ")}")
            if (f.services.isNotEmpty()) why.add("Сервіси: ${f.services.sorted().joinToString(", ")}")
            if (f.ports.isNotEmpty()) why.add("Відкриті порти: ${f.ports.sorted().joinToString(", ")}")
            return Result(t, name, listOfNotNull(f.upnpVendor?.takeIf { v -> model?.contains(v, true) != true }, model)
                .joinToString(" ").ifBlank { null }, why)
        }

        val upnp = f.upnpType?.lowercase().orEmpty()
        return when {
            f.isGateway -> done(DeviceType.ROUTER, "Це шлюз мережі")
            f.names.any(::isRouterName) -> done(DeviceType.ROUTER, "Ім'я роутера або точки доступу")
            appleModel?.startsWith("iPhone", true) == true || appleModel?.startsWith("iPad", true) == true ->
                done(DeviceType.PHONE, "Модель Apple: $appleModel")
            appleModel?.startsWith("Mac", true) == true || appleModel?.startsWith("iMac", true) == true ->
                done(DeviceType.SERVER, "Комп'ютер Apple: $appleModel")
            has("_googlecast") && speakerWords.any { castModel.orEmpty().lowercase().split(' ', '-').contains(it) } ->
                done(DeviceType.IOT, "Колонка або дисплей із Google Cast")
            has("_googlecast", "_androidtvremote") -> done(DeviceType.TV, "Приймає трансляцію Google Cast")
            has("_amzn-wplay") || "amazon" in f.upnpVendor.orEmpty().lowercase() ->
                done(DeviceType.TV, "Amazon Fire TV")
            upnp.contains("mediarenderer") || upnp.contains("dial") || upnp.contains("tvdevice") ->
                done(DeviceType.TV, "Оголошує себе медіаплеєром (UPnP)")
            upnp.contains("internetgateway") || upnp.contains("wlanaccesspoint") ->
                done(DeviceType.ROUTER, "Оголошує себе роутером (UPnP)")
            has("_ipp", "_printer", "_pdl-datastream") || 9100 in f.ports || 631 in f.ports ->
                done(DeviceType.PRINTER, "Сервіс друку")
            62078 in f.ports || has("_apple-mobdev2") -> done(DeviceType.PHONE, "Службовий порт iPhone / iPad")
            samsungPhone.containsMatchIn(words) || phoneWords.any { it in words } ->
                done(DeviceType.PHONE, "Ім'я схоже на телефон")
            pcWords.any { it in words } || 445 in f.ports || 139 in f.ports || has("_smb", "_workstation") ->
                done(DeviceType.SERVER, "Схоже на комп'ютер")
            554 in f.ports -> done(DeviceType.CAMERA, "Відеопотік RTSP")
            f.seeks.isNotEmpty() && f.ports.isEmpty() ->
                done(DeviceType.PHONE, "Шукає телевізор і не має відкритих портів — ймовірно телефон")
            has("_airplay", "_raop") -> done(DeviceType.TV, "Приймає AirPlay")
            else -> done(DeviceType.UNKNOWN, "Даних замало, щоб визначити тип")
        }
    }

    /** Чи є запит mDNS пошуком телевізора. */
    fun seekFromMdns(question: String): TvSeek? {
        val q = question.lowercase()
        return when {
            // 233637DE — ідентифікатор застосунку YouTube у Google Cast
            q.startsWith("_233637de._sub._googlecast.") -> TvSeek.YOUTUBE
            q.contains("_googlecast._tcp") -> TvSeek.CAST
            q.contains("_airplay._tcp") -> TvSeek.AIRPLAY
            q.contains("_androidtvremote") -> TvSeek.REMOTE
            else -> null
        }
    }

    /** Чи є запит SSDP M-SEARCH пошуком телевізора. */
    fun seekFromSsdp(st: String): TvSeek? {
        val s = st.lowercase()
        return when {
            s.contains("dial-multiscreen-org") -> TvSeek.DIAL
            s.contains("remotecontrolreceiver") || s.contains("second-screen") || s.contains("roku:ecp") -> TvSeek.REMOTE
            s.contains("mediarenderer") || s.contains("avtransport") -> TvSeek.DLNA
            else -> null
        }
    }

    private val generic = Regex(
        "(android|iphone|ipad|localhost|unknown|phone|espressif|wlan0|openwrt|unifi)([-_ ]?\\d{1,3})?", RegexOption.IGNORE_CASE
    )
    private val routerName = Regex(
        "openwrt|unifi|ubiquiti|ubnt|keenetic|mikrotik|(^|[-_ ])(udm|ucg|uxg)([-_ ]|$)", RegexOption.IGNORE_CASE
    )

    /** Однакові заводські імена; роутер сам дописує до них номер: «Android-3». */
    fun isGeneric(name: String): Boolean = generic.matches(name.trim())

    fun isRouterName(name: String): Boolean = routerName.containsMatchIn(name)

    /**
     * Запасний ключ, за яким пам'ятаємо «свій», коли MAC невідомий: ім'я пристрою.
     * Якщо воно типове («iPhone») або не унікальне в мережі — прив'язуємось до IP у цій підмережі.
     */
    fun knownKey(subnet: String, d: NetDevice, all: List<NetDevice>): String {
        val n = d.name?.trim()?.lowercase()
        val usable = n != null && !isGeneric(n) && all.count { it.name?.trim()?.lowercase() == n } == 1
        return if (usable) "name|$n|${d.type}" else "ip|$subnet|${d.ip}|${d.type}"
    }
}
