package ua.lars.netguard.audit

import ua.lars.netguard.data.DeviceType

/**
 * Відомі ЗАВОДСЬКІ (документовані в інструкціях) логіни/паролі за вендором.
 *
 * Це НЕ словник для підбору: тут лише кілька стандартних пар, які виробник
 * друкує в мануалі й на наклейці. Мета перевірки — виявити пристрої, де пароль
 * з коробки не змінили, і сказати «змініть його». По кілька спроб на сервіс,
 * зупинка на першому успіху — жодного перебору за словником.
 */
object DefaultCredentials {

    data class Cred(val user: String, val pass: String) {
        val shown: String get() = "$user / ${if (pass.isEmpty()) "(порожній)" else pass}"
    }

    private fun c(u: String, p: String) = Cred(u, p)

    // Невеликий загальний набір — тільки найтиповіші заводські пари.
    private val GENERIC = listOf(
        c("admin", "admin"), c("admin", ""), c("admin", "password"),
        c("admin", "12345"), c("admin", "1234"), c("root", "root"),
        c("admin", "123456"), c("user", "user")
    )

    private val byVendor: Map<String, List<Cred>> = mapOf(
        // Камери / реєстратори
        "hikvision" to listOf(c("admin", "12345"), c("admin", "admin"), c("admin", "")),
        "ezviz" to listOf(c("admin", "12345")),
        "dahua" to listOf(c("admin", "admin"), c("888888", "888888"), c("666666", "666666")),
        "amcrest" to listOf(c("admin", "admin")),
        "axis" to listOf(c("root", "pass"), c("root", "root"), c("root", "admin")),
        "uniview" to listOf(c("admin", "123456"), c("admin", "admin")),
        "reolink" to listOf(c("admin", "")),
        "foscam" to listOf(c("admin", ""), c("admin", "admin")),
        "vivotek" to listOf(c("root", "")),
        "hanwha" to listOf(c("admin", "4321"), c("admin", "1111111")),
        "tapo" to listOf(c("admin", "admin")),

        // Роутери / мережеве
        "mikrotik" to listOf(c("admin", "")),
        "tp-link" to listOf(c("admin", "admin")),
        "mercusys" to listOf(c("admin", "admin")),
        "d-link" to listOf(c("admin", ""), c("admin", "admin"), c("user", "")),
        "netgear" to listOf(c("admin", "password"), c("admin", "1234")),
        "tenda" to listOf(c("admin", "admin")),
        "zyxel" to listOf(c("admin", "1234"), c("admin", "admin")),
        "keenetic" to listOf(c("admin", "admin"), c("admin", "1234")),
        "ubiquiti" to listOf(c("ubnt", "ubnt")),
        "asus" to listOf(c("admin", "admin")),
        "huawei" to listOf(c("admin", "admin"), c("telecomadmin", "admintelecom")),
        "cudy" to listOf(c("admin", "admin")),

        // Принтери / інше
        "hp" to listOf(c("admin", "")),
        "xerox" to listOf(c("admin", "1111")),
        "synology" to listOf(c("admin", "")),
        "qnap" to listOf(c("admin", "admin"))
    )

    /** Пари для перевірки: спершу вендорські, потім загальні, без дублікатів. Макс. 8. */
    fun forDevice(vendor: String?, type: DeviceType): List<Cred> {
        val v = vendor?.lowercase()?.trim().orEmpty()
        val vend = byVendor.entries.firstOrNull { v.contains(it.key) }?.value ?: emptyList()
        val merged = LinkedHashSet<Cred>()
        merged.addAll(vend)
        merged.addAll(GENERIC)
        return merged.toList().take(8)
    }
}
