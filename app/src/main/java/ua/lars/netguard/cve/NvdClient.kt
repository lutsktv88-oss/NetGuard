package ua.lars.netguard.cve

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import ua.lars.netguard.data.Cve
import java.util.concurrent.TimeUnit

/**
 * Клієнт офіційної бази вразливостей NVD (National Vulnerability Database, США).
 * Шукає відомі CVE за вендором/продуктом і фільтрує за останні N років.
 * Без API-ключа ліміт 5 запитів / 30 с — тому запити рознесені в часі й кешуються.
 */
class NvdClient(private val apiKeyProvider: () -> String?) {

    private val json = Json { ignoreUnknownKeys = true }
    private val http = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .build()

    private val cache = HashMap<String, List<Cve>>()
    private val cacheMutex = Mutex()
    private val rateMutex = Mutex()
    private var lastRequestAt = 0L

    sealed interface Result {
        data class Ok(val cves: List<Cve>) : Result
        data class Error(val message: String) : Result
    }

    suspend fun lookup(keyword: String, years: Int = 6, maxItems: Int = 50): Result {
        val key = keyword.trim().lowercase()
        if (key.isBlank()) return Result.Ok(emptyList())

        cacheMutex.withLock { cache[key] }?.let { return Result.Ok(it) }

        return try {
            val raw = fetch(key)
            val cutoffYear = currentYear() - years
            val mapped = raw.vulnerabilities
                .map { it.cve }
                .mapNotNull { toCve(it) }
                .filter { (it.published.take(4).toIntOrNull() ?: 0) >= cutoffYear }
                .sortedWith(compareByDescending<Cve> { it.cvss ?: 0.0 }.thenByDescending { it.published })
                .take(maxItems)
            cacheMutex.withLock { cache[key] = mapped }
            Result.Ok(mapped)
        } catch (e: Throwable) {
            Result.Error(e.message ?: "Помилка запиту до NVD")
        }
    }

    private suspend fun fetch(keyword: String): NvdResponse = withContext(Dispatchers.IO) {
        throttle()
        val apiKey = apiKeyProvider()
        val url = "https://services.nvd.nist.gov/rest/json/cves/2.0".toHttpUrl().newBuilder()
            .addQueryParameter("keywordSearch", keyword)
            .addQueryParameter("resultsPerPage", "200")
            .build()
        val reqBuilder = Request.Builder().url(url).header("User-Agent", "NetGuard/1.0")
        if (!apiKey.isNullOrBlank()) reqBuilder.header("apiKey", apiKey)

        http.newCall(reqBuilder.build()).execute().use { resp ->
            if (resp.code == 403 || resp.code == 429) {
                throw IllegalStateException("Перевищено ліміт запитів NVD. Додайте безкоштовний API-ключ у налаштуваннях або зачекайте.")
            }
            if (!resp.isSuccessful) throw IllegalStateException("NVD HTTP ${resp.code}")
            val bodyStr = resp.body?.string().orEmpty()
            json.decodeFromString(NvdResponse.serializer(), bodyStr)
        }
    }

    /** Без ключа — 1 запит кожні ~6.5 с; з ключем — ~0.8 с. */
    private suspend fun throttle() {
        rateMutex.withLock {
            val minInterval = if (apiKeyProvider().isNullOrBlank()) 6500L else 800L
            val now = System.currentTimeMillis()
            val wait = lastRequestAt + minInterval - now
            if (wait > 0) delay(wait)
            lastRequestAt = System.currentTimeMillis()
        }
    }

    private fun toCve(c: NvdCve): Cve? {
        val desc = c.descriptions.firstOrNull { it.lang == "en" }?.value
            ?: c.descriptions.firstOrNull()?.value ?: return null
        val v31 = c.metrics.cvssMetricV31.firstOrNull()?.cvssData
        val v30 = c.metrics.cvssMetricV30.firstOrNull()?.cvssData
        val v2 = c.metrics.cvssMetricV2.firstOrNull()
        val score = v31?.baseScore ?: v30?.baseScore ?: v2?.cvssData?.baseScore
        val severity = v31?.baseSeverity ?: v30?.baseSeverity ?: v2?.baseSeverity
            ?: severityFromScore(score)
        return Cve(
            id = c.id,
            cvss = score,
            severity = severity,
            summary = desc.take(600),
            published = c.published.take(10)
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
}
