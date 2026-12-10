package ua.lars.netguard.cve

import kotlinx.serialization.Serializable

@Serializable
data class NvdResponse(
    val resultsPerPage: Int = 0,
    val startIndex: Int = 0,
    val totalResults: Int = 0,
    val vulnerabilities: List<NvdVulnerability> = emptyList()
)

@Serializable
data class NvdVulnerability(val cve: NvdCve)

@Serializable
data class NvdCve(
    val id: String,
    val published: String = "",
    val lastModified: String = "",
    val vulnStatus: String = "",
    val descriptions: List<NvdDescription> = emptyList(),
    val metrics: NvdMetrics = NvdMetrics(),
    val configurations: List<NvdConfiguration> = emptyList(),
    // Поля CISA KEV — NVD додає їх, якщо CVE у каталозі реально експлуатованих
    val cisaExploitAdd: String? = null,
    val cisaActionDue: String? = null,
    val cisaRequiredAction: String? = null,
    val cisaVulnerabilityName: String? = null
)

@Serializable
data class NvdDescription(val lang: String = "", val value: String = "")

@Serializable
data class NvdMetrics(
    val cvssMetricV40: List<NvdCvssMetric> = emptyList(),
    val cvssMetricV31: List<NvdCvssMetric> = emptyList(),
    val cvssMetricV30: List<NvdCvssMetric> = emptyList(),
    val cvssMetricV2: List<NvdCvssMetricV2> = emptyList()
)

@Serializable
data class NvdCvssMetric(
    val type: String = "",
    val cvssData: NvdCvssData = NvdCvssData()
)

@Serializable
data class NvdCvssData(
    val baseScore: Double? = null,
    val baseSeverity: String? = null,
    val vectorString: String? = null,
    val attackVector: String? = null,
    val accessVector: String? = null
)

@Serializable
data class NvdCvssMetricV2(
    val type: String = "",
    val cvssData: NvdCvssData = NvdCvssData(),
    val baseSeverity: String? = null
)

@Serializable
data class NvdConfiguration(
    val operator: String? = null,
    val negate: Boolean = false,
    val nodes: List<NvdNode> = emptyList()
)

@Serializable
data class NvdNode(
    val operator: String = "OR",
    val negate: Boolean = false,
    val cpeMatch: List<NvdCpeMatch> = emptyList()
)

@Serializable
data class NvdCpeMatch(
    val vulnerable: Boolean = false,
    val criteria: String = "",
    val versionStartIncluding: String? = null,
    val versionStartExcluding: String? = null,
    val versionEndIncluding: String? = null,
    val versionEndExcluding: String? = null
)

// ---------- Внутрішнє, вже розібране представлення ----------

/** Розібраний CPE 2.3 + діапазон версій. */
data class CpeMatch(
    val part: String,        // o = ОС/прошивка, h = залізо, a = застосунок
    val vendor: String,
    val product: String,
    val version: String,     // "*" (будь-яка), "-" (н/з) або конкретна
    val startIncl: String?,
    val startExcl: String?,
    val endIncl: String?,
    val endExcl: String?,
    val vulnerable: Boolean
) {
    val hasRange: Boolean
        get() = startIncl != null || startExcl != null || endIncl != null || endExcl != null

    val isAnyVersion: Boolean
        get() = !hasRange && (version == "*" || version == "-" || version.isBlank())

    /** Назва продукту без суфіксів _firmware, щоб порівнювати з моделлю. */
    val productBase: String
        get() = product.removeSuffix("_firmware").removeSuffix("_firmware_image")
}

/** Одна «конфігурація» NVD: набір CPE, що разом описують вразливу систему. */
data class CveConfig(val matches: List<CpeMatch>)

/** CVE з NVD у вигляді, придатному для звірки з пристроєм. */
data class NvdRecord(
    val id: String,
    val published: String,
    val summary: String,
    val cvss: Double?,
    val severity: String,
    val vector: String?,
    val attackVector: String?,
    val kevAdded: String?,
    val vulnStatus: String,
    val configs: List<CveConfig>
)
