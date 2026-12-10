package ua.lars.netguard.data

/** Тип пристрою, визначений за фінгерпринтом. */
enum class DeviceType(val uaLabel: String) {
    ROUTER("Роутер / шлюз"),
    SWITCH("Комутатор (switch)"),
    CAMERA("IP-камера / відеореєстратор"),
    PRINTER("Принтер / МФУ"),
    TV("Телевізор / медіаплеєр"),
    NAS("NAS / сховище"),
    SERVER("Сервер / сервіс"),
    IOT("IoT / розумний пристрій"),
    PHONE("Телефон / планшет"),
    UNKNOWN("Невідомий пристрій")
}

/** Рівень ризику для кольорового бейджа. */
enum class RiskLevel {
    NONE, LOW, MEDIUM, HIGH, CRITICAL;

    /** На один щабель нижче (не нижче LOW). */
    fun demote(): RiskLevel = when (this) {
        CRITICAL -> HIGH
        HIGH -> MEDIUM
        MEDIUM -> LOW
        else -> this
    }

    companion object {
        fun fromCvss(score: Double?): RiskLevel = when {
            score == null -> LOW
            score >= 9.0 -> CRITICAL
            score >= 7.0 -> HIGH
            score >= 4.0 -> MEDIUM
            else -> LOW
        }

        fun max(a: RiskLevel, b: RiskLevel): RiskLevel = if (a.ordinal >= b.ordinal) a else b
    }
}

data class PortInfo(
    val port: Int,
    val service: String,
    val banner: String? = null
)

/** Наскільки CVE реально стосується саме цього пристрою. */
enum class CveVerdict(val uaLabel: String, val uaHint: String) {
    CONFIRMED("Підтверджено", "модель і версія прошивки потрапляють у вразливий діапазон"),
    LIKELY("Ймовірно", "збігається вендор/продукт, але модель або прошивку не вдалося визначити точно"),
    CHECK("Перевірити", "NVD не містить точних даних про вразливі версії — звірте вручну"),
    NOT_AFFECTED("Не стосується", "модель або версія прошивки поза вразливим діапазоном")
}

/** Чи доступний з мережі сервіс, через який експлуатується вразливість. */
enum class Exposure(val uaLabel: String) {
    EXPOSED("Сервіс доступний у мережі"),
    NOT_EXPOSED("Вразливий сервіс закритий"),
    LOCAL_ONLY("Лише локальний/фізичний доступ"),
    UNKNOWN("Вектор не визначено")
}

data class Cve(
    val id: String,
    val cvss: Double?,          // базовий бал (v3.1 / v3.0 / v2)
    val severity: String,       // CRITICAL / HIGH / MEDIUM / LOW
    val summary: String,
    val published: String,      // YYYY-MM-DD
    val url: String = "https://nvd.nist.gov/vuln/detail/$id",
    val vector: String? = null,         // CVSS-вектор
    val attackVector: String? = null,   // NETWORK / ADJACENT_NETWORK / LOCAL / PHYSICAL
    val kev: Boolean = false,           // у каталозі CISA KEV — реально експлуатується
    val kevAdded: String? = null,
    val verdict: CveVerdict = CveVerdict.CHECK,
    val exposure: Exposure = Exposure.UNKNOWN,
    val reasons: List<String> = emptyList(),
    val fixedIn: String? = null,        // мінімальна версія, де виправлено
    val affectedProducts: List<String> = emptyList(),
    val epss: Double? = null,           // ймовірність експлуатації за 30 днів (0..1)
    val epssPercentile: Double? = null
) {
    val baseRisk: RiskLevel get() = RiskLevel.fromCvss(cvss)

    /** Ризик з урахуванням вердикту й досяжності. */
    val effectiveRisk: RiskLevel
        get() {
            var r = baseRisk
            when (verdict) {
                CveVerdict.NOT_AFFECTED -> return RiskLevel.NONE
                CveVerdict.CHECK -> r = r.demote().let { if (it.ordinal > RiskLevel.MEDIUM.ordinal) RiskLevel.MEDIUM else it }
                CveVerdict.LIKELY -> if (!kev) r = r.demote()
                CveVerdict.CONFIRMED -> Unit
            }
            if (exposure == Exposure.NOT_EXPOSED || exposure == Exposure.LOCAL_ONLY) r = r.demote()
            if (kev && verdict == CveVerdict.CONFIRMED && exposure != Exposure.NOT_EXPOSED) {
                r = RiskLevel.max(r, RiskLevel.HIGH)
            }
            return r
        }

    /** Пріоритет для сортування: що латати першим. */
    val priority: Double
        get() {
            val v = when (verdict) {
                CveVerdict.CONFIRMED -> 100.0
                CveVerdict.LIKELY -> 60.0
                CveVerdict.CHECK -> 20.0
                CveVerdict.NOT_AFFECTED -> 0.0
            }
            val e = when (exposure) {
                Exposure.EXPOSED -> 1.0
                Exposure.UNKNOWN -> 0.8
                Exposure.NOT_EXPOSED, Exposure.LOCAL_ONLY -> 0.4
            }
            return (v + (cvss ?: 5.0) * 4 + (if (kev) 40.0 else 0.0) + (epss ?: 0.0) * 50) * e
        }
}

/** Знахідка конфігурації (не CVE): відкритий Telnet, SNMP public, потік без пароля тощо. */
data class Finding(
    val id: String,
    val title: String,
    val detail: String,
    val severity: RiskLevel,
    val fix: String
)

/** Робоча заводська пара логін/пароль, знайдена на пристрої. */
data class WeakCredential(
    val service: String,   // "Веб (HTTP)" / "Відео (RTSP)"
    val port: Int,
    val username: String,
    val password: String
) {
    val shown: String get() = "$username / ${if (password.isEmpty()) "(порожній)" else password}"
}

/** Знайдений у мережі пристрій з усіма зібраними даними. */
data class ScannedDevice(
    val ip: String,
    val hostname: String? = null,
    val macVendorHint: String? = null,
    val type: DeviceType = DeviceType.UNKNOWN,
    val vendor: String? = null,
    val model: String? = null,
    val firmware: String? = null,
    val openPorts: List<PortInfo> = emptyList(),
    val evidence: List<String> = emptyList(),   // звідки взяли висновок (банери тощо)
    val cves: List<Cve> = emptyList(),          // релевантні (CONFIRMED / LIKELY / CHECK)
    val dismissedCves: List<Cve> = emptyList(), // відсіяні як «не стосується»
    val otherProductsSkipped: Int = 0,          // CVE інших продуктів того ж вендора
    val findings: List<Finding> = emptyList(),
    val cveKeyword: String? = null,              // ключ профілю/запиту, за яким шукали CVE
    val cveLoading: Boolean = false,
    val cveError: String? = null,
    val isGateway: Boolean = false,
    val manualOverride: Boolean = false,
    val snmpOpen: Boolean = false,
    val upnp: Boolean = false,
    val weakCreds: List<WeakCredential> = emptyList(),
    val credScanDone: Boolean = false,
    val credScanning: Boolean = false
) {
    val title: String
        get() = listOfNotNull(vendor, model).joinToString(" ").ifBlank { type.uaLabel }

    val confirmedCount: Int get() = cves.count { it.verdict == CveVerdict.CONFIRMED }
    val likelyCount: Int get() = cves.count { it.verdict == CveVerdict.LIKELY }
    val checkCount: Int get() = cves.count { it.verdict == CveVerdict.CHECK }
    val kevCount: Int get() = cves.count { it.kev && it.verdict != CveVerdict.NOT_AFFECTED }

    val risk: RiskLevel
        get() {
            var r = RiskLevel.NONE
            cves.forEach { r = RiskLevel.max(r, it.effectiveRisk) }
            findings.forEach { r = RiskLevel.max(r, it.severity) }
            // Заводський пароль = повний доступ до пристрою: завжди критично.
            if (weakCreds.isNotEmpty()) r = RiskLevel.CRITICAL
            return r
        }

    /** Оцінка 0..100 (100 — чисто). */
    val score: Int
        get() {
            var s = 100.0
            cves.forEach { c ->
                val w = when (c.effectiveRisk) {
                    RiskLevel.CRITICAL -> 25.0
                    RiskLevel.HIGH -> 12.0
                    RiskLevel.MEDIUM -> 5.0
                    RiskLevel.LOW -> 1.5
                    RiskLevel.NONE -> 0.0
                }
                s -= w
            }
            findings.forEach { f ->
                s -= when (f.severity) {
                    RiskLevel.CRITICAL -> 30.0
                    RiskLevel.HIGH -> 15.0
                    RiskLevel.MEDIUM -> 7.0
                    RiskLevel.LOW -> 2.0
                    RiskLevel.NONE -> 0.0
                }
            }
            if (weakCreds.isNotEmpty()) s -= 45.0
            return s.coerceIn(0.0, 100.0).toInt()
        }

    val criticalCount: Int get() = cves.count { it.effectiveRisk == RiskLevel.CRITICAL }
    val highCount: Int get() = cves.count { it.effectiveRisk == RiskLevel.HIGH }
}

/** Фаза роботи сканера для індикації прогресу. */
sealed interface ScanPhase {
    data object Idle : ScanPhase
    data class Discovering(val checked: Int, val total: Int) : ScanPhase
    data class Fingerprinting(val done: Int, val total: Int) : ScanPhase
    data class CheckingCve(val done: Int, val total: Int) : ScanPhase
    data class CredCheck(val done: Int, val total: Int) : ScanPhase
    data object Enriching : ScanPhase
    data object Done : ScanPhase
}

data class ScanUiState(
    val phase: ScanPhase = ScanPhase.Idle,
    val isScanning: Boolean = false,
    val ssidOrNetwork: String? = null,
    val subnet: String? = null,
    val gatewayIp: String? = null,
    val localIp: String? = null,
    val targetInput: String = "",
    val targetError: String? = null,
    val targetHostCount: Int = 0,
    val scannedTarget: String? = null,
    val devices: List<ScannedDevice> = emptyList(),
    val message: String? = null,
    val finishedAt: Long? = null
) {
    val networkScore: Int?
        get() = if (devices.isEmpty()) null else devices.minOf { it.score }.let { worst ->
            // зважено: найгірший пристрій важить половину, середнє — іншу половину
            ((worst + devices.map { it.score }.average()) / 2).toInt()
        }
}

fun gradeOf(score: Int): String = when {
    score >= 90 -> "A"
    score >= 75 -> "B"
    score >= 60 -> "C"
    score >= 40 -> "D"
    else -> "F"
}
