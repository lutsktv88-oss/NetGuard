package ua.lars.netguard.cve

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit

/**
 * Клієнт NVD API 2.0 (National Vulnerability Database).
 * На відміну від простого пошуку за словом, тягне повні дані CPE-конфігурацій
 * (які моделі й діапазони версій вразливі) — це дає змогу реально звірити
 * CVE з моделлю й прошивкою конкретного пристрою, а не показувати все підряд.
 * Без API-ключа ліміт 5 запитів / 30 с — тому запити рознесені в часі й кешуються.
 */
class NvdClient(private val apiKeyProvider: () -> String?) {

    private val json = Json { ignoreUnknownKeys = true; isLenient = true }
    private val http = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(60, TimeUnit.SECONDS)
        .build()

    private val cache = HashMap<String, List<NvdRecord>>()
    private val cacheMutex = Mutex()
    private val rateMutex = Mutex()
    private var lastRequestAt = 0L

    sealed interface Result {
        data class Ok(val records: List<NvdRecord>) : Result
        data class Error(val message: String) : Result
    }

    /**
     * Завантажує CVE за запитом за останні [years] років.
     * NVD віддає результати від найстаріших, тому спершу дізнаємось загальну
     * кількість, а потім читаємо сторінки з кінця (найсвіжіші).
     */
    suspend fun fetch(query: NvdQuery, years: Int, maxPages: Int = 4, pageSize: Int = 500): Result {
        val cacheKey = "${query.key}|$years"
        cacheMutex.withLock { cache[cacheKey] }?.let { return Result.Ok(it) }

        return try {
            val cutoffYear = currentYear() - years
            val probe = request(query, startIndex = 0, size = 1)
            val total = probe.totalResults
            val out = LinkedHashMap<String, NvdRecord>()
            if (total > 0) {
                var start = maxOf(0, total - pageSize)
                var pages = 0
                while (pages < maxPages) {
                    val page = request(query, startIndex = start, size = pageSize)
                    var oldestYear = Int.MAX_VALUE
                    page.vulnerabilities.forEach { v ->
                        val y = v.cve.published.take(4).toIntOrNull() ?: 0
                        if (y < oldestYear) oldestYear = y
                        if (y >= cutoffYear) toRecord(v.cve)?.let { out[it.id] = it }
                    }
                    pages++
                    if (start == 0 || oldestYear < cutoffYear) break
                    start = maxOf(0, start - pageSize)
                }
            }
            val list = out.values.sortedByDescending { it.published }
            cacheMutex.withLock { cache[cacheKey] = list }
            Result.Ok(list)
        } catch (e: Throwable) {
            Result.Error(e.message ?: "Помилка запиту до NVD")
        }
    }

    private suspend fun request(query: NvdQuery, startIndex: Int, size: Int): NvdResponse =
        withContext(Dispatchers.IO) {
            var attempt = 0
            while (true) {
                throttle()
                val b = "https://services.nvd.nist.gov/rest/json/cves/2.0".toHttpUrl().newBuilder()
                when (query) {
                    is NvdQuery.Cpe -> b.addQueryParameter("virtualMatchString", query.match)
                    is NvdQuery.Keyword -> b.addQueryParameter("keywordSearch", query.words)
                }
                b.addQueryParameter("noRejected", null)
                b.addQueryParameter("resultsPerPage", size.toString())
                b.addQueryParameter("startIndex", startIndex.toString())
                val req = Request.Builder().url(b.build()).header("User-Agent", "NetGuard/1.1")
                apiKeyProvider()?.takeIf { it.isNotBlank() }?.let { req.header("apiKey", it) }

                val result: NvdResponse? = http.newCall(req.build()).execute().use { resp ->
                    when {
                        resp.code == 403 || resp.code == 429 || resp.code == 503 -> null
                        !resp.isSuccessful -> throw IllegalStateException("NVD HTTP ${resp.code}")
                        else -> json.decodeFromString(NvdResponse.serializer(), resp.body?.string().orEmpty())
                    }
                }
                if (result != null) return@withContext result
                attempt++
                if (attempt >= 3) {
                    throw IllegalStateException(
                        "NVD обмежує частоту запитів. Додайте безкоштовний API-ключ у налаштуваннях або повторіть пізніше."
                    )
                }
                delay(8000L * attempt)
            }
            @Suppress("UNREACHABLE_CODE")
            throw IllegalStateException("unreachable")
        }

    /** Без ключа — 1 запит кожні ~6.5 с; з ключем — ~0.7 с. */
    private suspend fun throttle() {
        rateMutex.withLock {
            val minInterval = if (apiKeyProvider().isNullOrBlank()) 6500L else 700L
            val now = System.currentTimeMillis()
            val wait = lastRequestAt + minInterval - now
            if (wait > 0) delay(wait)
            lastRequestAt = System.currentTimeMillis()
        }
    }

    private val cpeSplit = Regex("(?<!\\\\):")

    private fun parseCpe(m: NvdCpeMatch): CpeMatch? {
        val p = m.criteria.split(cpeSplit)
        if (p.size < 6 || p[0] != "cpe") return null
        return CpeMatch(
            part = p[2],
            vendor = p[3].lowercase(),
            product = p[4].lowercase().replace("\\", ""),
            version = p[5],
            startIncl = m.versionStartIncluding,
            startExcl = m.versionStartExcluding,
            endIncl = m.versionEndIncluding,
            endExcl = m.versionEndExcluding,
            vulnerable = m.vulnerable
        )
    }

    private fun toRecord(c: NvdCve): NvdRecord? {
        if (c.vulnStatus.equals("Rejected", true)) return null
        val desc = c.descriptions.firstOrNull { it.lang == "en" }?.value
            ?: c.descriptions.firstOrNull()?.value ?: return null

        // Беремо оцінку від NVD (Primary), інакше — від постачальника (Secondary)
        val v31 = (c.metrics.cvssMetricV31.firstOrNull { it.type == "Primary" } ?: c.metrics.cvssMetricV31.firstOrNull())?.cvssData
        val v30 = (c.metrics.cvssMetricV30.firstOrNull { it.type == "Primary" } ?: c.metrics.cvssMetricV30.firstOrNull())?.cvssData
        val v40 = c.metrics.cvssMetricV40.firstOrNull()?.cvssData
        val v2m = c.metrics.cvssMetricV2.firstOrNull()
        val main = v31 ?: v30 ?: v40
        val score = main?.baseScore ?: v2m?.cvssData?.baseScore
        val severity = main?.baseSeverity ?: v2m?.baseSeverity ?: severityFromScore(score)
        val av = main?.attackVector ?: v2m?.cvssData?.accessVector

        val configs = c.configurations.flatMap { cfg ->
            // AND-конфігурація (прошивка + залізо) — одна CveConfig; OR — кожен вузол окремо
            if (cfg.operator.equals("AND", true)) {
                listOf(CveConfig(cfg.nodes.filter { !it.negate }.flatMap { n -> n.cpeMatch.mapNotNull { parseCpe(it) } }))
            } else {
                cfg.nodes.filter { !it.negate }.map { n -> CveConfig(n.cpeMatch.mapNotNull { parseCpe(it) }) }
            }
        }.filter { it.matches.isNotEmpty() }

        return NvdRecord(
            id = c.id,
            published = c.published.take(10),
            summary = desc.take(900),
            cvss = score,
            severity = severity,
            vector = main?.vectorString ?: v2m?.cvssData?.vectorString,
            attackVector = av,
            kevAdded = c.cisaExploitAdd,
            vulnStatus = c.vulnStatus,
            configs = configs
        )
    }

    private fun severityFromScore(score: Double?): String = when {
        score == null -> "UNKNOWN"
        score >= 9.0 -> "CRITICAL"
        score >= 7.0 -> "HIGH"
        score >= 4.0 -> "MEDIUM"
        else -> "LOW"
    }

    private fun currentYear(): Int =
        java.util.Calendar.getInstance().get(java.util.Calendar.YEAR)

    // ---------------- EPSS (FIRST.org) ----------------

    data class Epss(val score: Double, val percentile: Double)

    private val epssCache = HashMap<String, Epss>()

    /**
     * EPSS — ймовірність, що CVE почнуть реально експлуатувати протягом 30 днів.
     * Безкоштовний API без ключа; помилки не критичні (просто без EPSS).
     */
    suspend fun epss(ids: Collection<String>): Map<String, Epss> = withContext(Dispatchers.IO) {
        val need = synchronized(epssCache) { ids.filter { it !in epssCache }.distinct() }
        need.chunked(80).forEach { chunk ->
            runCatching {
                val url = "https://api.first.org/data/v1/epss".toHttpUrl().newBuilder()
                    .addQueryParameter("cve", chunk.joinToString(","))
                    .build()
                http.newCall(Request.Builder().url(url).header("User-Agent", "NetGuard/1.1").build())
                    .execute().use { resp ->
                        if (!resp.isSuccessful) return@use
                        val root = json.parseToJsonElement(resp.body?.string().orEmpty()) as? JsonObject ?: return@use
                        root["data"]?.jsonArray?.forEach { el ->
                            val o = el.jsonObject
                            val id = o["cve"]?.jsonPrimitive?.content ?: return@forEach
                            val s = o["epss"]?.jsonPrimitive?.content?.toDoubleOrNull() ?: return@forEach
                            val p = o["percentile"]?.jsonPrimitive?.content?.toDoubleOrNull() ?: 0.0
                            synchronized(epssCache) { epssCache[id] = Epss(s, p) }
                        }
                    }
            }
        }
        synchronized(epssCache) { ids.mapNotNull { id -> epssCache[id]?.let { id to it } }.toMap() }
    }
}
