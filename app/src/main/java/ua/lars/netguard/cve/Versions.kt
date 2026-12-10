package ua.lars.netguard.cve

/**
 * Порівняння версій прошивок у «дикому» форматі:
 * 6.49.10, V5.5.82 build 190220, V2.800.0000016.0.R, 1.0.3rc2, 3.0.0.4.386_51665 …
 */
object Versions {

    private val buildSuffix = Regex("[\\s_(]+(build|bld|b)\\s*[0-9].*$", RegexOption.IGNORE_CASE)
    private val tokenRe = Regex("[0-9]+|[a-z]+")
    private val preRelease = setOf("alpha", "a", "beta", "b", "rc", "pre", "dev", "test")

    fun normalize(raw: String): String {
        var v = raw.trim().lowercase()
        v = v.removePrefix("version").trim().removePrefix("ver").trim()
        if (v.startsWith("v") && v.length > 1 && v[1].isDigit()) v = v.substring(1)
        v = buildSuffix.replace(v, "")
        return v.trim()
    }

    private fun tokens(raw: String): List<Any> =
        tokenRe.findAll(normalize(raw)).map { m ->
            val s = m.value
            if (s[0].isDigit()) (s.trimStart('0').ifEmpty { "0" }.take(18).toLongOrNull() ?: 0L) else s
        }.toList()

    /** Чи схоже це взагалі на номер версії (є хоч одна цифра). */
    fun looksLikeVersion(raw: String?): Boolean =
        raw != null && raw.any { it.isDigit() } && raw.length <= 64

    /** <0, якщо a<b; 0 якщо рівні; >0 якщо a>b. */
    fun compare(a: String, b: String): Int {
        val ta = tokens(a)
        val tb = tokens(b)
        val n = maxOf(ta.size, tb.size)
        for (i in 0 until n) {
            val x = ta.getOrNull(i)
            val y = tb.getOrNull(i)
            if (x == null || y == null) {
                val rest = x ?: y
                // «1.0rc1» < «1.0»; «1.0.1» > «1.0»; «1.0.0» == «1.0»
                val sign = if (x == null) -1 else 1
                return when {
                    rest is Long -> if (rest == 0L && allZeroTail(if (x == null) tb else ta, i)) 0 else sign
                    rest is String && rest in preRelease -> -sign
                    else -> sign
                }
            }
            if (x is Long && y is Long) {
                if (x != y) return x.compareTo(y)
            } else if (x is String && y is String) {
                if (x != y) {
                    val xp = x in preRelease
                    val yp = y in preRelease
                    if (xp != yp) return if (xp) -1 else 1
                    return x.compareTo(y)
                }
            } else {
                // число проти літер: число «старше» (1.0.1 > 1.0.rc)
                return if (x is Long) 1 else -1
            }
        }
        return 0
    }

    private fun allZeroTail(t: List<Any>, from: Int): Boolean =
        (from until t.size).all { t[it] == 0L }

    /**
     * Чи потрапляє [version] у діапазон CPE-збігу.
     * Повертає null, якщо діапазон не задано взагалі (тобто «всі версії»).
     */
    fun inRange(version: String, m: CpeMatch): Boolean? {
        if (!m.hasRange) {
            if (m.version == "*" || m.version == "-" || m.version.isBlank()) return null
            return compare(version, m.version.replace("\\", "")) == 0
        }
        m.startIncl?.let { if (compare(version, it) < 0) return false }
        m.startExcl?.let { if (compare(version, it) <= 0) return false }
        m.endIncl?.let { if (compare(version, it) > 0) return false }
        m.endExcl?.let { if (compare(version, it) >= 0) return false }
        return true
    }

    /** Людський опис діапазону для пояснень. */
    fun describe(m: CpeMatch): String {
        if (!m.hasRange) {
            return if (m.version == "*" || m.version == "-") "усі версії" else "версія ${m.version.replace("\\", "")}"
        }
        val parts = mutableListOf<String>()
        m.startIncl?.let { parts.add("≥ $it") }
        m.startExcl?.let { parts.add("> $it") }
        m.endIncl?.let { parts.add("≤ $it") }
        m.endExcl?.let { parts.add("< $it") }
        return parts.joinToString(" і ")
    }
}
