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
enum class RiskLevel { NONE, LOW, MEDIUM, HIGH, CRITICAL }

data class PortInfo(
    val port: Int,
    val service: String,
    val banner: String? = null
)

data class Cve(
    val id: String,
    val cvss: Double?,          // базовий бал (v3.1 / v3.0 / v2)
    val severity: String,       // CRITICAL / HIGH / MEDIUM / LOW
    val summary: String,
    val published: String,      // YYYY-MM-DD
    val url: String = "https://nvd.nist.gov/vuln/detail/$id"
) {
    val riskLevel: RiskLevel
        get() = when {
            cvss == null -> RiskLevel.LOW
            cvss >= 9.0 -> RiskLevel.CRITICAL
            cvss >= 7.0 -> RiskLevel.HIGH
            cvss >= 4.0 -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }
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
    val cves: List<Cve> = emptyList(),
    val cveKeyword: String? = null,              // за яким запитом шукали CVE
    val cveLoading: Boolean = false,
    val cveError: String? = null,
    val isGateway: Boolean = false
) {
    val title: String
        get() = listOfNotNull(vendor, model).joinToString(" ").ifBlank { type.uaLabel }

    val risk: RiskLevel
        get() {
            if (cves.isEmpty()) return RiskLevel.NONE
            val max = cves.mapNotNull { it.cvss }.maxOrNull() ?: 0.0
            return when {
                max >= 9.0 -> RiskLevel.CRITICAL
                max >= 7.0 -> RiskLevel.HIGH
                max >= 4.0 -> RiskLevel.MEDIUM
                else -> RiskLevel.LOW
            }
        }

    val criticalCount: Int get() = cves.count { it.riskLevel == RiskLevel.CRITICAL }
    val highCount: Int get() = cves.count { it.riskLevel == RiskLevel.HIGH }
}

/** Фаза роботи сканера для індикації прогресу. */
sealed interface ScanPhase {
    data object Idle : ScanPhase
    data class Discovering(val checked: Int, val total: Int) : ScanPhase
    data class Fingerprinting(val done: Int, val total: Int) : ScanPhase
    data class CheckingCve(val done: Int, val total: Int) : ScanPhase
    data object Done : ScanPhase
}

data class ScanUiState(
    val phase: ScanPhase = ScanPhase.Idle,
    val isScanning: Boolean = false,
    val ssidOrNetwork: String? = null,
    val subnet: String? = null,
    val gatewayIp: String? = null,
    val localIp: String? = null,
    val devices: List<ScannedDevice> = emptyList(),
    val message: String? = null
)
