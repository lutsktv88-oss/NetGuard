package ua.lars.netguard.scan

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * Мінімальний клієнт SNMP v1 (GET) для зчитування sysDescr/sysName.
 * Часто містить точну модель і версію прошивки свічів, роутерів, принтерів.
 * Все обгорнуто в try/catch — за будь-якої проблеми повертає null.
 */
data class SnmpInfo(val sysDescr: String?, val sysName: String?)

object SnmpProbe {

    private val OID_SYS_DESCR = byteArrayOf(0x2B, 6, 1, 2, 1, 1, 1, 0) // 1.3.6.1.2.1.1.1.0
    private val OID_SYS_NAME = byteArrayOf(0x2B, 6, 1, 2, 1, 1, 5, 0)  // 1.3.6.1.2.1.1.5.0

    suspend fun query(ip: String, community: String = "public", timeoutMs: Int = 900): SnmpInfo? =
        withContext(Dispatchers.IO) {
            val descr = get(ip, OID_SYS_DESCR, community, timeoutMs)
            if (descr == null) {
                null
            } else {
                val name = get(ip, OID_SYS_NAME, community, timeoutMs)
                SnmpInfo(descr, name)
            }
        }

    private fun get(ip: String, oid: ByteArray, community: String, timeoutMs: Int): String? {
        return try {
            val packet = buildGet(oid, community)
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs
                val addr = InetAddress.getByName(ip)
                sock.send(DatagramPacket(packet, packet.size, addr, 161))
                val buf = ByteArray(4096)
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                extractValue(buf.copyOf(resp.length), oid)
            }
        } catch (_: Throwable) {
            null
        }
    }

    // --- BER-кодування ---
    private fun len(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), (n and 0xff).toByte())
    }

    private fun tlv(tag: Int, value: ByteArray): ByteArray =
        byteArrayOf(tag.toByte()) + len(value.size) + value

    private fun int(v: Int): ByteArray {
        if (v == 0) return tlv(0x02, byteArrayOf(0))
        val out = ArrayList<Byte>()
        var x = v
        while (x != 0) {
            out.add(0, (x and 0xff).toByte())
            x = x ushr 8
        }
        if (out[0].toInt() and 0x80 != 0) out.add(0, 0)
        return tlv(0x02, out.toByteArray())
    }

    private fun buildGet(oid: ByteArray, community: String): ByteArray {
        val varbind = tlv(0x30, tlv(0x06, oid) + byteArrayOf(0x05, 0x00))
        val varbindList = tlv(0x30, varbind)
        val pduBody = int(1) + int(0) + int(0) + varbindList           // request-id, err-status, err-index
        val pdu = tlv(0xA0, pduBody)                                   // GetRequest
        val message = int(0) + tlv(0x04, community.toByteArray()) + pdu // version v1 + community + pdu
        return tlv(0x30, message)
    }

    /** Знаходить OID у відповіді й зчитує наступний за ним OCTET STRING. */
    private fun extractValue(resp: ByteArray, oid: ByteArray): String? {
        val needle = byteArrayOf(0x06, oid.size.toByte()) + oid
        val idx = indexOf(resp, needle)
        if (idx < 0) return null
        var p = idx + needle.size
        if (p >= resp.size) return null
        val tag = resp[p].toInt() and 0xff
        p++
        if (p >= resp.size) return null
        var length = resp[p].toInt() and 0xff
        p++
        if (length and 0x80 != 0) {
            val n = length and 0x7f
            if (n <= 0 || p + n > resp.size) return null
            length = 0
            repeat(n) { length = (length shl 8) or (resp[p++].toInt() and 0xff) }
        }
        if (p + length > resp.size || length < 0) return null
        if (tag != 0x04) return null // очікуємо OCTET STRING
        return resp.decodeToString(p, p + length).trim().takeIf { it.isNotBlank() }
    }

    private fun indexOf(data: ByteArray, pattern: ByteArray): Int {
        if (pattern.isEmpty() || data.size < pattern.size) return -1
        outer@ for (i in 0..data.size - pattern.size) {
            for (j in pattern.indices) {
                if (data[i + j] != pattern[j]) continue@outer
            }
            return i
        }
        return -1
    }
}
