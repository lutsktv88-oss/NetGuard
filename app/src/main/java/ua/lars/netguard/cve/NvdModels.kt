package ua.lars.netguard.cve

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class NvdResponse(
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
    val descriptions: List<NvdDescription> = emptyList(),
    val metrics: NvdMetrics = NvdMetrics()
)

@Serializable
data class NvdDescription(val lang: String = "", val value: String = "")

@Serializable
data class NvdMetrics(
    val cvssMetricV31: List<NvdCvssMetric> = emptyList(),
    val cvssMetricV30: List<NvdCvssMetric> = emptyList(),
    val cvssMetricV2: List<NvdCvssMetricV2> = emptyList()
)

@Serializable
data class NvdCvssMetric(val cvssData: NvdCvssData = NvdCvssData())

@Serializable
data class NvdCvssData(
    val baseScore: Double? = null,
    val baseSeverity: String? = null
)

@Serializable
data class NvdCvssMetricV2(
    val cvssData: NvdCvssData = NvdCvssData(),
    @SerialName("baseSeverity") val baseSeverity: String? = null
)
