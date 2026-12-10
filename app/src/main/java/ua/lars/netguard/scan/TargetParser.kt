package ua.lars.netguard.scan

/**
 * Розбір цілі сканування, введеної вручну. Підтримує (можна кілька через кому/пробіл):
 *  - 192.168.1.10               — одна адреса
 *  - 192.168.1.0/24             — підмережа (CIDR, від /16)
 *  - 192.168.1.10-50            — діапазон останнього октету
 *  - 192.168.1.10-192.168.1.80  — повний діапазон
 *  - 192.168.1.*                — уся /24
 */
object TargetParser {

    data class Parsed(val hosts: List<String>, val error: String?)

    const val MAX_HOSTS = 4096

    private val ipRe = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")

    fun parse(input: String, limit: Int = MAX_HOSTS): Parsed {
        val tokens = input.split(',', ';', ' ', '\n', '\t').map { it.trim() }.filter { it.isNotEmpty() }
        if (tokens.isEmpty()) return Parsed(emptyList(), "Вкажіть IP, діапазон або підмережу")

        val out = LinkedHashSet<String>()
        for (t in tokens) {
            val range: LongRange = when {
                t.endsWith(".*") -> {
                    val base = ipToLong("${t.removeSuffix(".*")}.0") ?: return bad(t)
                    (base + 1)..(base + 254)
                }
                t.contains('/') -> {
                    val ip = ipToLong(t.substringBefore('/')) ?: return bad(t)
                    val prefix = t.substringAfter('/').toIntOrNull() ?: return bad(t)
                    if (prefix !in 16..32) return Parsed(emptyList(), "Префікс /$prefix не підтримується (допустимо /16…/32)")
                    val mask = if (prefix == 0) 0L else (0xffffffffL shl (32 - prefix)) and 0xffffffffL
                    val net = ip and mask
                    val bcast = net or (mask.inv() and 0xffffffffL)
                    if (prefix >= 31) net..bcast else (net + 1)..(bcast - 1)
                }
                t.contains('-') -> {
                    val a = t.substringBefore('-')
                    val b = t.substringAfter('-')
                    val start = ipToLong(a) ?: return bad(t)
                    val end = if (b.contains('.')) {
                        ipToLong(b) ?: return bad(t)
                    } else {
                        val last = b.toIntOrNull()?.takeIf { it in 0..255 } ?: return bad(t)
                        (start and 0xffffff00L) or last.toLong()
                    }
                    if (end < start) return Parsed(emptyList(), "Діапазон «$t»: кінець менший за початок")
                    start..end
                }
                else -> {
                    val ip = ipToLong(t) ?: return bad(t)
                    ip..ip
                }
            }
            val size = range.last - range.first + 1
            if (out.size + size > limit) {
                return Parsed(emptyList(), "Забагато адрес (${out.size + size}). Максимум $limit — звузьте діапазон, напр. /20 або /24")
            }
            for (v in range) out.add(longToIp(v))
        }
        return Parsed(out.toList(), null)
    }

    /** Кількість адрес без помилки (для підказки під полем). */
    fun preview(input: String): Pair<Int, String?> {
        val p = parse(input)
        return p.hosts.size to p.error
    }

    /** Що підставити за замовчуванням: ваша підмережа (не ширше /24, щоб не чекати вічність). */
    fun defaultFor(env: NetworkEnv?): String {
        if (env == null) return ""
        val prefix = if (env.prefixLength < 24) 24 else env.prefixLength
        return "${NetworkTools.networkAddress(env.localIp, prefix)}/$prefix"
    }

    private fun bad(t: String) = Parsed(emptyList(), "Не розпізнано «$t». Приклади: 192.168.1.0/24, 10.0.0.5-60, 192.168.0.1")

    fun ipToLong(ip: String): Long? {
        val m = ipRe.matchEntire(ip.trim()) ?: return null
        var v = 0L
        for (i in 1..4) {
            val o = m.groupValues[i].toInt()
            if (o > 255) return null
            v = (v shl 8) or o.toLong()
        }
        return v
    }

    fun longToIp(v: Long): String =
        "${(v shr 24) and 0xff}.${(v shr 16) and 0xff}.${(v shr 8) and 0xff}.${v and 0xff}"
}
