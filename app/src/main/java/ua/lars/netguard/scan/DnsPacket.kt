package ua.lars.netguard.scan

import java.io.ByteArrayOutputStream

/** Мінімальний кодек DNS/mDNS: рівно те, що треба для імен і сервісів у локальній мережі. */
object DnsPacket {

    const val A = 1
    const val PTR = 12
    const val TXT = 16
    const val SRV = 33

    data class Question(val name: String, val type: Int)

    /** [data] — IP для A, ім'я для PTR/SRV; [txt] — пари ключ=значення для TXT. */
    data class Record(
        val name: String,
        val type: Int,
        val data: String? = null,
        val txt: Map<String, String> = emptyMap()
    )

    data class Message(
        val id: Int,
        val isResponse: Boolean,
        val questions: List<Question>,
        val records: List<Record>
    )

    fun query(questions: List<Question>, id: Int = 0, recursion: Boolean = false): ByteArray {
        val out = ByteArrayOutputStream()
        fun u16(v: Int) { out.write((v shr 8) and 0xff); out.write(v and 0xff) }
        u16(id)
        u16(if (recursion) 0x0100 else 0)
        u16(questions.size)
        u16(0); u16(0); u16(0)
        for (q in questions) {
            q.name.trimEnd('.').split('.').forEach { label ->
                val b = label.toByteArray(Charsets.UTF_8)
                require(b.size in 1..63) { "bad label" }
                out.write(b.size)
                out.write(b)
            }
            out.write(0)
            u16(q.type)
            u16(1)
        }
        return out.toByteArray()
    }

    fun reverseName(ip: String): String = ip.split('.').reversed().joinToString(".") + ".in-addr.arpa"

    /** Дані приходять із мережі від кого завгодно, тож зіпсований пакет — це просто null. */
    fun parse(buf: ByteArray, len: Int): Message? = try {
        Reader(buf, len).message()
    } catch (_: RuntimeException) {
        null
    }

    private class Reader(private val b: ByteArray, private val len: Int) {
        private var pos = 0

        private fun u8(at: Int): Int {
            if (at < 0 || at >= len) throw IllegalArgumentException("short packet")
            return b[at].toInt() and 0xff
        }

        private fun u16(): Int {
            val v = (u8(pos) shl 8) or u8(pos + 1)
            pos += 2
            return v
        }

        private fun name(): String {
            val labels = ArrayList<String>()
            var p = pos
            var jumped = false
            var steps = 0
            while (true) {
                if (++steps > 128) throw IllegalArgumentException("name loop")
                val n = u8(p)
                when {
                    n == 0 -> {
                        if (!jumped) pos = p + 1
                        return labels.joinToString(".")
                    }
                    n and 0xc0 == 0xc0 -> {
                        val target = ((n and 0x3f) shl 8) or u8(p + 1)
                        if (!jumped) pos = p + 2
                        jumped = true
                        p = target
                    }
                    else -> {
                        u8(p + n)
                        labels.add(String(b, p + 1, n, Charsets.UTF_8))
                        p += n + 1
                    }
                }
            }
        }

        fun message(): Message {
            val id = u16()
            val flags = u16()
            val qd = u16()
            val total = u16() + u16() + u16()
            val qs = ArrayList<Question>()
            repeat(qd) {
                val n = name()
                val t = u16()
                u16()
                qs.add(Question(n, t))
            }
            val rs = ArrayList<Record>()
            repeat(total) {
                val n = name()
                val t = u16()
                u16()
                pos += 4
                val size = u16()
                val start = pos
                if (start + size > len) throw IllegalArgumentException("short record")
                when (t) {
                    A -> if (size == 4) rs.add(Record(n, t, (0..3).joinToString(".") { u8(start + it).toString() }))
                    PTR -> rs.add(Record(n, t, name()))
                    SRV -> { pos = start + 6; rs.add(Record(n, t, name())) }
                    TXT -> rs.add(Record(n, t, txt = txt(start, size)))
                }
                pos = start + size
            }
            return Message(id, flags and 0x8000 != 0, qs, rs)
        }

        private fun txt(start: Int, size: Int): Map<String, String> {
            val m = LinkedHashMap<String, String>()
            var p = start
            while (p < start + size) {
                val n = u8(p)
                if (n > 0 && p + n < start + size) {
                    val s = String(b, p + 1, n, Charsets.UTF_8)
                    if ('=' in s) m[s.substringBefore('=').lowercase()] = s.substringAfter('=')
                }
                p += n + 1
            }
            return m
        }
    }
}
