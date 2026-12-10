package ua.lars.netguard.report

import ua.lars.netguard.data.CveVerdict
import ua.lars.netguard.data.RiskLevel
import ua.lars.netguard.data.ScanUiState
import ua.lars.netguard.data.gradeOf
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Текстовий звіт (Markdown) для «Поділитися» — у Telegram, пошту, нотатки. */
object ReportBuilder {

    private fun risk(r: RiskLevel) = when (r) {
        RiskLevel.NONE -> "чисто"
        RiskLevel.LOW -> "низький"
        RiskLevel.MEDIUM -> "середній"
        RiskLevel.HIGH -> "високий"
        RiskLevel.CRITICAL -> "КРИТИЧНИЙ"
    }

    fun build(s: ScanUiState): String = buildString {
        val date = SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault()).format(Date(s.finishedAt ?: System.currentTimeMillis()))
        appendLine("# NetGuard — звіт аудиту мережі")
        appendLine("Дата: $date")
        appendLine("Ціль: ${s.scannedTarget ?: s.targetInput}")
        s.gatewayIp?.let { appendLine("Шлюз: $it") }
        s.networkScore?.let { appendLine("Оцінка мережі: $it/100 (${gradeOf(it)})") }
        val all = s.devices
        appendLine(
            "Пристроїв: ${all.size} • CVE підтверджено: ${all.sumOf { it.confirmedCount }} • " +
                "ймовірно: ${all.sumOf { it.likelyCount }} • під активною експлуатацією (KEV): ${all.sumOf { it.kevCount }} • " +
                "проблем конфігурації: ${all.sumOf { it.findings.size }} • " +
                "заводський пароль: ${all.count { it.weakCreds.isNotEmpty() }}"
        )
        appendLine()

        all.forEach { d ->
            appendLine("## ${d.title} — ${d.ip}${if (d.isGateway) " (шлюз)" else ""}")
            appendLine("Тип: ${d.type.uaLabel} • Ризик: ${risk(d.risk)} • Оцінка: ${d.score}/100")
            appendLine("Прошивка: ${d.firmware ?: "не визначено"}${if (d.manualOverride) " (вказано вручну)" else ""}")
            if (d.openPorts.isNotEmpty()) appendLine("Порти: ${d.openPorts.joinToString(", ") { "${it.port}/${it.service}" }}")
            if (d.weakCreds.isNotEmpty()) {
                appendLine("⚠ ЗАВОДСЬКИЙ ПАРОЛЬ:")
                d.weakCreds.forEach { w -> appendLine("- ${w.service} (порт ${w.port}): ${w.shown} — негайно змінити") }
            }
            if (d.findings.isNotEmpty()) {
                appendLine("Проблеми конфігурації:")
                d.findings.forEach { f -> appendLine("- [${risk(f.severity)}] ${f.title}. Що зробити: ${f.fix}") }
            }
            val top = d.cves.filter { it.verdict != CveVerdict.CHECK }.take(10)
            if (top.isNotEmpty()) {
                appendLine("Вразливості:")
                top.forEach { c ->
                    val extra = listOfNotNull(
                        c.cvss?.let { "CVSS %.1f".format(it) },
                        if (c.kev) "KEV" else null,
                        c.epss?.let { "EPSS %.0f%%".format(it * 100) },
                        c.fixedIn?.let { "виправлено у $it" }
                    ).joinToString(", ")
                    appendLine("- ${c.id} [${c.verdict.uaLabel}] $extra")
                }
            }
            val check = d.cves.count { it.verdict == CveVerdict.CHECK }
            if (check > 0) appendLine("Потребують ручної перевірки: $check CVE")
            if (d.dismissedCves.isNotEmpty()) appendLine("Відсіяно як неактуальні для цієї моделі/прошивки: ${d.dismissedCves.size}")
            appendLine()
        }
        appendLine("_Звіт сформовано NetGuard. Дані CVE: NVD (nist.gov), EPSS: FIRST.org, KEV: CISA._")
    }
}
