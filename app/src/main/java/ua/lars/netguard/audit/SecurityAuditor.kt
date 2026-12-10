package ua.lars.netguard.audit

import ua.lars.netguard.data.DeviceType
import ua.lars.netguard.data.Finding
import ua.lars.netguard.data.RiskLevel
import ua.lars.netguard.fingerprint.DeviceInfo
import ua.lars.netguard.fingerprint.HttpBanner

/**
 * Пасивні перевірки конфігурації — те, що часто небезпечніше за CVE:
 * відкриті небезпечні сервіси, SNMP «public», відеопотік без пароля,
 * адмінка без HTTPS, слабкі/прострочені сертифікати, UPnP на шлюзі.
 * Нічого не ламає й паролів не підбирає.
 */
object SecurityAuditor {

    data class Input(
        val type: DeviceType,
        val vendor: String?,
        val isGateway: Boolean,
        val ports: Set<Int>,
        val banners: List<HttpBanner>,
        val snmpPublic: Boolean,
        val upnpPresent: Boolean,
        val openRtspPath: String?,
        val deviceInfo: DeviceInfo?
    )

    fun audit(i: Input): List<Finding> {
        val f = ArrayList<Finding>()
        val p = i.ports

        if (5555 in p) f += Finding(
            "adb", "ADB (налагодження Android) відкритий у мережі",
            "Порт 5555: будь-хто в мережі може встановлювати застосунки й виконувати команди на пристрої без пароля.",
            RiskLevel.CRITICAL, "Вимкніть «Налагодження по мережі / ADB over network» у параметрах розробника."
        )
        if (23 in p || 2323 in p) f += Finding(
            "telnet", "Telnet увімкнено",
            "Логін і пароль передаються відкритим текстом; Telnet — головна ціль ботнетів типу Mirai.",
            RiskLevel.HIGH, "Вимкніть Telnet, для керування використовуйте SSH або веб-інтерфейс через HTTPS."
        )
        if (i.snmpPublic) f += Finding(
            "snmp-public", "SNMP відповідає на community «public»",
            "Будь-хто в мережі читає конфігурацію, інтерфейси, ARP/маршрути, інколи — паролі в конфігах.",
            RiskLevel.HIGH, "Змініть community на складний або перейдіть на SNMPv3 з автентифікацією; вимкніть SNMP, якщо не потрібен."
        )
        i.openRtspPath?.let { path ->
            f += Finding(
                "rtsp-open", "Відеопотік доступний без пароля",
                "RTSP DESCRIBE на $path повернув відео без авторизації — будь-хто в мережі бачить камеру.",
                RiskLevel.HIGH, "Увімкніть автентифікацію RTSP (Digest) у налаштуваннях камери/NVR."
            )
        }
        i.deviceInfo?.takeIf { it.unauthenticated }?.let { d ->
            f += Finding(
                "info-leak-${d.source}", "${d.source} віддає дані пристрою без пароля",
                "Модель, прошивка${if (d.serial != null) ", серійний номер" else ""} доступні без авторизації — " +
                    "це полегшує підбір експлойтів під конкретну версію.",
                if (d.source.contains("ISAPI")) RiskLevel.HIGH else RiskLevel.MEDIUM,
                "Увімкніть автентифікацію ONVIF/ISAPI (режим Digest) і оновіть прошивку."
            )
        }
        if (34567 in p) f += Finding(
            "xmeye", "Сервіс XMeye/Sofia (порт 34567)",
            "Протокол дешевих DVR/NVR на платформі Xiongmai: відомі обходи автентифікації й «хмарні» бекдори.",
            RiskLevel.HIGH, "Ізолюйте реєстратор в окремий VLAN без доступу в інтернет, вимкніть хмару/P2P, оновіть прошивку."
        )
        if (21 in p) f += Finding(
            "ftp", "FTP без шифрування",
            "Облікові дані й файли передаються відкритим текстом.",
            RiskLevel.MEDIUM, "Вимкніть FTP або замініть на SFTP/FTPS."
        )
        if (3389 in p) f += Finding(
            "rdp", "RDP відкритий",
            "Віддалений робочий стіл — часта ціль підбору паролів і експлойтів (BlueKeep тощо).",
            RiskLevel.MEDIUM, "Увімкніть NLA, обмежте доступ фаєрволом/VPN, переконайтесь, що Windows оновлена."
        )
        if (1883 in p) f += Finding(
            "mqtt", "MQTT без TLS (1883)",
            "Брокер IoT-повідомлень без шифрування; часто й без пароля — можна читати й керувати пристроями.",
            RiskLevel.MEDIUM, "Увімкніть автентифікацію і TLS (порт 8883), обмежте доступ."
        )
        if (8291 in p) f += Finding(
            "winbox", "Winbox доступний",
            "Керування MikroTik через Winbox мало критичні CVE (напр. CVE-2018-14847).",
            RiskLevel.MEDIUM, "IP → Services: обмежте Winbox адресами адмін-мережі; оновіть RouterOS."
        )
        if (8728 in p) f += Finding(
            "mt-api", "MikroTik API без шифрування (8728)",
            "API RouterOS приймає логін/пароль відкритим текстом.",
            RiskLevel.MEDIUM, "Вимкніть api або залиште лише api-ssl (8729) з обмеженням за адресами."
        )
        if (7547 in p) f += Finding(
            "tr069", "TR-069 (CWMP) відповідає",
            "Інтерфейс віддаленого керування провайдером; історично — масові атаки на роутери через нього.",
            RiskLevel.MEDIUM, "Якщо роутер ваш (не провайдерський) — вимкніть TR-069/CWMP."
        )
        if (i.isGateway && i.upnpPresent) f += Finding(
            "upnp-igd", "UPnP на роутері увімкнено",
            "Будь-який пристрій у мережі (зокрема заражений) може сам відкрити порт назовні.",
            RiskLevel.LOW, "Вимкніть UPnP, якщо не потрібен для консолей/торентів; прокидайте порти вручну."
        )
        if (445 in p && i.type != DeviceType.SERVER && i.type != DeviceType.NAS && i.type != DeviceType.UNKNOWN) f += Finding(
            "smb", "SMB на ${i.type.uaLabel.lowercase()}",
            "Спільний доступ до файлів на нетиповому пристрої. Переконайтесь, що вимкнено SMBv1 і гостьовий доступ.",
            RiskLevel.LOW, "Вимкніть SMBv1 та анонімний доступ; залиште лише потрібні шари з паролем."
        )

        // ---- Веб-адмінка
        val plain = i.banners.filter { it.scheme == "http" && !it.redirectedToHttps }
        val tls = i.banners.filter { it.scheme == "https" || it.redirectedToHttps }
        if (plain.any { it.hasLoginForm || it.authRealm != null } && tls.isEmpty()) f += Finding(
            "http-admin", "Вхід в адмінку без HTTPS",
            "Пароль адміністратора передається відкритим текстом (порт ${plain.first().port}) — його можна перехопити в мережі.",
            if (i.type == DeviceType.ROUTER || i.type == DeviceType.CAMERA) RiskLevel.MEDIUM else RiskLevel.LOW,
            "Увімкніть HTTPS для веб-інтерфейсу і вимкніть HTTP (або перенаправлення на HTTPS)."
        )
        plain.firstOrNull { it.status == 200 && !it.hasLoginForm && it.authRealm == null && looksLikeAdmin(it) }?.let { b ->
            f += Finding(
                "http-noauth", "Сторінка керування відкривається без входу?",
                "Порт ${b.port} повернув сторінку налаштувань без форми входу чи HTTP-авторизації. Перевірте вручну.",
                RiskLevel.MEDIUM, "Встановіть пароль адміністратора; переконайтесь, що налаштування не доступні анонімно."
            )
        }
        val now = System.currentTimeMillis()
        tls.forEach { b ->
            b.certNotAfter?.let { if (it < now) f += Finding(
                "cert-expired-${b.port}", "Сертифікат HTTPS прострочений (порт ${b.port})",
                "Браузер показуватиме попередження, користувачі звикають їх ігнорувати — так працює MITM.",
                RiskLevel.LOW, "Перевипустіть сертифікат або оновіть прошивку."
            ) }
            b.certKeyBits?.let { bits ->
                val rsa = b.certSigAlg?.contains("RSA", true) == true
                if (rsa && bits < 2048) f += Finding(
                    "cert-weak-${b.port}", "Слабкий ключ сертифіката ($bits біт, порт ${b.port})",
                    "RSA-ключі коротші за 2048 біт вважаються зламуваними.",
                    RiskLevel.MEDIUM, "Згенеруйте новий сертифікат з RSA 2048+/ECDSA."
                )
            }
            b.certSigAlg?.let { alg ->
                if (alg.contains("MD5", true) || alg.contains("SHA1", true)) f += Finding(
                    "cert-sha1-${b.port}", "Застарілий підпис сертифіката ($alg)",
                    "MD5/SHA-1 підписи не вважаються надійними.",
                    RiskLevel.LOW, "Перевипустіть сертифікат із SHA-256."
                )
            }
        }
        return f.distinctBy { it.id }.sortedByDescending { it.severity.ordinal }
    }

    private val adminWords = listOf("system settings", "configuration", "status", "wan", "wireless", "network settings",
        "налаштування", "admin", "dashboard", "device info")

    private fun looksLikeAdmin(b: HttpBanner): Boolean {
        val t = (b.title.orEmpty() + " " + b.bodySnippet.take(1500)).lowercase()
        if (t.contains("login") || t.contains("sign in") || t.contains("password") || t.contains("вхід")) return false
        return adminWords.count { t.contains(it) } >= 2
    }
}
