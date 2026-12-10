package ua.lars.netguard.cve

import ua.lars.netguard.data.Cve
import ua.lars.netguard.data.CveVerdict
import ua.lars.netguard.data.Exposure

/**
 * Серце «реальної» перевірки: для кожної CVE з NVD вирішує, чи стосується вона
 * саме цього пристрою — порівнюючи модель і прошивку з CPE-конфігураціями та
 * діапазонами версій, і чи доступний з мережі сервіс, через який її експлуатують.
 */
object CveMatcher {

    data class DeviceFacts(
        val model: String?,
        val firmware: String?,
        val openPorts: Set<Int>,
        val snmpOpen: Boolean,
        val upnp: Boolean
    )

    data class Outcome(
        val relevant: List<Cve>,     // CONFIRMED / LIKELY / CHECK
        val dismissed: List<Cve>,    // NOT_AFFECTED
        val otherProducts: Int       // CVE інших продуктів вендора (відкинуті фільтром)
    )

    private enum class ModelState { MATCH, GENERIC, MISMATCH, UNKNOWN }

    fun evaluate(records: List<NvdRecord>, profile: VendorProfile, dev: DeviceFacts): Outcome {
        val relevant = ArrayList<Cve>()
        val dismissed = ArrayList<Cve>()
        var other = 0
        // Модель вважаємо відомою лише якщо вона схожа на артикул (є цифри),
        // інакше «Network Camera» відсіяла б справжні вразливості.
        val modelKey = norm(dev.model)?.takeIf { k -> k.count { it.isDigit() } >= 2 }
        val fw = dev.firmware?.takeIf { Versions.looksLikeVersion(it) }

        for (r in records) {
            // 1) Конфігурації, що стосуються нашого вендора (і категорії продукту)
            val cfgs = r.configs.filter { cfg -> cfg.matches.any { isOurs(it, profile) } }

            if (r.configs.isEmpty()) {
                // NVD ще не розібрав CVE — CPE немає. Лишаємо як «перевірити»,
                // але тільки якщо в описі є наш вендор/продукт.
                if (profile.productFilter != null && !profile.productFilter.containsMatchIn(r.summary)) {
                    other++; continue
                }
                relevant.add(
                    base(r, dev).copy(
                        verdict = CveVerdict.CHECK,
                        reasons = listOf("NVD ще аналізує цю CVE (статус «${r.vulnStatus}») — немає даних про вразливі версії")
                    )
                )
                continue
            }
            if (cfgs.isEmpty()) { other++; continue }

            // 2) Модель
            var modelState = ModelState.UNKNOWN
            val products = LinkedHashSet<String>()
            val modelOkCfgs = ArrayList<CveConfig>()
            var sawSpecific = false
            for (cfg in cfgs) {
                val ourProducts = cfg.matches.filter { it.vendor in profile.cpeVendors || profile.cpeVendors.isEmpty() }
                ourProducts.forEach { products.add(it.productBase) }
                val hardware = ourProducts.filter { it.part == "h" }
                val specific = hardware.isNotEmpty() || ourProducts.any { looksLikeModel(it.productBase) }
                if (!specific) {
                    modelOkCfgs.add(cfg)
                    if (modelState != ModelState.MATCH) modelState = ModelState.GENERIC
                    continue
                }
                sawSpecific = true
                if (modelKey == null) {
                    modelOkCfgs.add(cfg)
                    continue
                }
                if (ourProducts.any { modelMatches(modelKey, norm(it.productBase)) }) {
                    modelOkCfgs.add(cfg)
                    modelState = ModelState.MATCH
                }
            }
            if (modelState == ModelState.UNKNOWN && sawSpecific && modelKey != null && modelOkCfgs.isEmpty()) {
                modelState = ModelState.MISMATCH
            }

            val reasons = ArrayList<String>()
            val productList = products.take(6).toList()

            if (modelState == ModelState.MISMATCH) {
                reasons.add("Вразливі лише моделі: ${productList.joinToString(", ")} — у вас ${dev.model}")
                dismissed.add(base(r, dev).copy(verdict = CveVerdict.NOT_AFFECTED, reasons = reasons, affectedProducts = productList))
                continue
            }

            // 3) Версія прошивки
            val vulnMatches = modelOkCfgs.flatMap { c -> c.matches.filter { it.vulnerable && (it.vendor in profile.cpeVendors || profile.cpeVendors.isEmpty()) } }
                .ifEmpty { modelOkCfgs.flatMap { c -> c.matches.filter { it.vulnerable } } }
            val fixedIn = vulnMatches.mapNotNull { it.endExcl }.maxWithOrNull(Comparator { a, b -> Versions.compare(a, b) })
            val ranges = vulnMatches.map { Versions.describe(it) }.distinct().take(3)

            var versionState: Boolean? = null   // true = у діапазоні, false = поза, null = невідомо
            var allVersions = false
            if (fw != null) {
                val checks = vulnMatches.map { Versions.inRange(fw, it) }
                versionState = when {
                    checks.any { it == true } -> true
                    checks.all { it == null } -> { allVersions = true; true }
                    checks.any { it == null } -> { allVersions = true; true }
                    else -> false
                }
            } else if (vulnMatches.isNotEmpty() && vulnMatches.all { it.isAnyVersion }) {
                allVersions = true
            }

            if (versionState == false) {
                reasons.add("Прошивка $fw поза вразливим діапазоном (${ranges.joinToString("; ")})")
                dismissed.add(
                    base(r, dev).copy(
                        verdict = CveVerdict.NOT_AFFECTED, reasons = reasons,
                        fixedIn = fixedIn, affectedProducts = productList
                    )
                )
                continue
            }

            val verdict: CveVerdict
            when {
                versionState == true && !allVersions && (modelState == ModelState.MATCH || modelState == ModelState.GENERIC) -> {
                    verdict = CveVerdict.CONFIRMED
                    reasons.add("Прошивка $fw у вразливому діапазоні (${ranges.joinToString("; ")})")
                    if (modelState == ModelState.MATCH) reasons.add("Модель збігається з CPE: ${productList.take(3).joinToString(", ")}")
                }
                versionState == true && allVersions && modelState == ModelState.MATCH -> {
                    verdict = CveVerdict.CONFIRMED
                    reasons.add("Для моделі вразливі всі версії прошивки (часто — знятий з підтримки пристрій)")
                }
                versionState == true -> {
                    verdict = CveVerdict.LIKELY
                    reasons.add("Прошивка $fw у вразливому діапазоні, але точну модель не визначено")
                    reasons.add("Вразливі продукти: ${productList.joinToString(", ")}")
                }
                modelState == ModelState.MATCH -> {
                    verdict = CveVerdict.LIKELY
                    reasons.add("Модель збігається (${productList.take(3).joinToString(", ")}), прошивку не визначено")
                    reasons.add("Вразливі версії: ${ranges.joinToString("; ")}")
                }
                else -> {
                    verdict = CveVerdict.CHECK
                    reasons.add("Не вдалося визначити модель/прошивку. Вразливі: ${productList.joinToString(", ")} (${ranges.joinToString("; ")})")
                }
            }
            if (r.kevAdded != null) reasons.add("У каталозі CISA KEV з ${r.kevAdded}: реально використовується зловмисниками")

            val c = base(r, dev).copy(
                verdict = verdict,
                reasons = reasons,
                fixedIn = fixedIn,
                affectedProducts = productList
            )
            relevant.add(c)
        }
        return Outcome(
            relevant.sortedByDescending { it.priority },
            dismissed.sortedByDescending { it.cvss ?: 0.0 },
            other
        )
    }

    private fun base(r: NvdRecord, dev: DeviceFacts): Cve {
        val exposure = exposureOf(r, dev)
        val reasons = ArrayList<String>()
        return Cve(
            id = r.id,
            cvss = r.cvss,
            severity = r.severity,
            summary = r.summary,
            published = r.published,
            vector = r.vector,
            attackVector = r.attackVector,
            kev = r.kevAdded != null,
            kevAdded = r.kevAdded,
            exposure = exposure,
            reasons = reasons
        )
    }

    // ---------------- Досяжність (вектор атаки + відкриті сервіси) ----------------

    private val httpPorts = setOf(80, 81, 88, 443, 2000, 5000, 7547, 8000, 8008, 8080, 8081, 8089, 8443, 8888, 9000)

    private data class ServiceHint(val words: Regex, val ports: Set<Int>, val name: String)

    private val SERVICE_HINTS = listOf(
        ServiceHint(Regex("\\btelnet", RegexOption.IGNORE_CASE), setOf(23, 2323), "Telnet"),
        ServiceHint(Regex("\\bssh\\b|dropbear", RegexOption.IGNORE_CASE), setOf(22), "SSH"),
        ServiceHint(Regex("\\bftp\\b", RegexOption.IGNORE_CASE), setOf(21), "FTP"),
        ServiceHint(Regex("\\bsmb\\b|samba|cifs", RegexOption.IGNORE_CASE), setOf(139, 445), "SMB"),
        ServiceHint(Regex("\\brtsp\\b", RegexOption.IGNORE_CASE), setOf(554), "RTSP"),
        ServiceHint(Regex("tr-069|\\bcwmp\\b", RegexOption.IGNORE_CASE), setOf(7547), "TR-069"),
        ServiceHint(Regex("winbox", RegexOption.IGNORE_CASE), setOf(8291), "Winbox"),
        ServiceHint(Regex("\\bmqtt\\b", RegexOption.IGNORE_CASE), setOf(1883), "MQTT"),
        ServiceHint(Regex("\\bipp\\b|internet printing", RegexOption.IGNORE_CASE), setOf(631), "IPP"),
        ServiceHint(Regex("\\blpd\\b", RegexOption.IGNORE_CASE), setOf(515), "LPD"),
        ServiceHint(Regex("\\badb\\b|android debug", RegexOption.IGNORE_CASE), setOf(5555), "ADB"),
        ServiceHint(Regex("\\brdp\\b|remote desktop", RegexOption.IGNORE_CASE), setOf(3389), "RDP")
    )
    private val webHint = Regex("web (interface|server|management|ui|service)|\\bhttp\\b|\\bcgi\\b|\\.cgi|\\.php|\\.asp|url|uri|endpoint|api\\b|httpd|lighttpd|boa|goahead|login page|admin (panel|page|interface)|isapi", RegexOption.IGNORE_CASE)
    private val snmpHint = Regex("\\bsnmp", RegexOption.IGNORE_CASE)
    private val upnpHint = Regex("\\bupnp|\\bssdp|miniupnp", RegexOption.IGNORE_CASE)

    private fun exposureOf(r: NvdRecord, dev: DeviceFacts): Exposure {
        val av = r.attackVector?.uppercase()
        if (av == "LOCAL" || av == "PHYSICAL") return Exposure.LOCAL_ONLY
        val d = r.summary
        val mentioned = ArrayList<Boolean>()
        SERVICE_HINTS.forEach { h -> if (h.words.containsMatchIn(d)) mentioned.add(h.ports.any { it in dev.openPorts }) }
        if (snmpHint.containsMatchIn(d)) mentioned.add(dev.snmpOpen || 161 in dev.openPorts)
        if (upnpHint.containsMatchIn(d)) mentioned.add(dev.upnp)
        if (webHint.containsMatchIn(d)) mentioned.add(dev.openPorts.any { it in httpPorts })
        return when {
            mentioned.isEmpty() -> if (av == null) Exposure.UNKNOWN else Exposure.EXPOSED.takeIf { dev.openPorts.isNotEmpty() } ?: Exposure.UNKNOWN
            mentioned.any { it } -> Exposure.EXPOSED
            else -> Exposure.NOT_EXPOSED
        }
    }

    // ---------------- Порівняння моделей ----------------

    private fun isOurs(m: CpeMatch, p: VendorProfile): Boolean {
        val vendorOk = p.cpeVendors.isEmpty() || m.vendor in p.cpeVendors
        if (!vendorOk) return false
        val f = p.productFilter ?: return true
        return f.containsMatchIn(m.product)
    }

    /** Лише літери/цифри в нижньому регістрі. */
    private fun norm(s: String?): String? =
        s?.lowercase()?.filter { it.isLetterOrDigit() }?.takeIf { it.length >= 2 }

    /** Чи схожа назва продукту на конкретну модель (є цифри й дефіс/літери: ds-2cd2032-i, rt-ax88u). */
    private fun looksLikeModel(product: String): Boolean {
        val digits = product.count { it.isDigit() }
        return digits >= 2 && product.length >= 4 &&
            !GENERIC_PRODUCTS.any { product.startsWith(it) }
    }

    private val GENERIC_PRODUCTS = listOf(
        "routeros", "winbox", "swos", "fortios", "ios", "junos", "arubaos", "tizen", "webos", "tvos",
        "diskstation_manager", "dsm", "qts", "quts", "adm", "tos", "edgeos", "unifi", "keeneticos",
        "zynos", "ndms", "openwrt", "android", "linux", "futuresmart", "smart_hub", "vidaa"
    )

    /**
     * Модель з пристрою vs продукт CPE. Допускає «x»-шаблони серій
     * (ds-2cd2xx2 ↔ ds-2cd2142) і префікси (rt-ax88u ↔ rt-ax88u_pro не збігається, а ds-2cd2032-i ↔ ds-2cd2032).
     */
    private fun modelMatches(model: String, product: String?): Boolean {
        if (product == null || product.length < 3) return false
        if (model == product) return true
        if (product.length >= 5 && (model.startsWith(product) || product.startsWith(model) && model.length >= 5)) return true
        if (model.length >= 5 && product.contains(model)) return true
        // x-шаблон: кожна 'x' у продукті = будь-який символ
        if (product.contains('x') && product.length >= 5) {
            val n = minOf(product.length, model.length)
            if (n >= 5) {
                var ok = true
                for (i in 0 until n) {
                    val pc = product[i]
                    if (pc != 'x' && pc != model[i]) { ok = false; break }
                }
                if (ok && model.length >= product.length - 1) return true
            }
        }
        return false
    }
}
