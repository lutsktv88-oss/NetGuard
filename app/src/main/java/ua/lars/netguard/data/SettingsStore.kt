package ua.lars.netguard.data

import android.content.Context
import android.content.SharedPreferences

/** Прості налаштування на SharedPreferences. */
class SettingsStore(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("netguard_settings", Context.MODE_PRIVATE)

    var nvdApiKey: String
        get() = prefs.getString(KEY_API, "").orEmpty()
        set(value) = prefs.edit().putString(KEY_API, value.trim()).apply()

    var years: Int
        get() = prefs.getInt(KEY_YEARS, 6)
        set(value) = prefs.edit().putInt(KEY_YEARS, value.coerceIn(1, 15)).apply()

    var maxParallelism: Int
        get() = prefs.getInt(KEY_PARALLEL, 48)
        set(value) = prefs.edit().putInt(KEY_PARALLEL, value.coerceIn(8, 128)).apply()

    var portTimeoutMs: Int
        get() = prefs.getInt(KEY_TIMEOUT, 600)
        set(value) = prefs.edit().putInt(KEY_TIMEOUT, value.coerceIn(200, 2000)).apply()

    var epssEnabled: Boolean
        get() = prefs.getBoolean(KEY_EPSS, true)
        set(value) = prefs.edit().putBoolean(KEY_EPSS, value).apply()

    var activeChecks: Boolean
        get() = prefs.getBoolean(KEY_ACTIVE, true)
        set(value) = prefs.edit().putBoolean(KEY_ACTIVE, value).apply()

    var lastTarget: String
        get() = prefs.getString(KEY_TARGET, "").orEmpty()
        set(value) = prefs.edit().putString(KEY_TARGET, value.trim()).apply()

    /** Користувач підтвердив, що розуміє суть перевірки паролів (показуємо діалог раз). */
    var credCheckAck: Boolean
        get() = prefs.getBoolean(KEY_CRED_ACK, false)
        set(value) = prefs.edit().putBoolean(KEY_CRED_ACK, value).apply()

    /** Автоматично запускати перевірку паролів одразу після сканування. За замовчуванням — ні. */
    var credAutoAfterScan: Boolean
        get() = prefs.getBoolean(KEY_CRED_AUTO, false)
        set(value) = prefs.edit().putBoolean(KEY_CRED_AUTO, value).apply()

    /** Пристрої, які користувач позначив як свої (ключі з DeviceGuess.knownKey). */
    var knownDevices: Set<String>
        get() = prefs.getStringSet(KEY_KNOWN, emptySet()).orEmpty().toSet()
        set(value) = prefs.edit().putStringSet(KEY_KNOWN, value).apply()

    companion object {
        private const val KEY_KNOWN = "known_devices"
        private const val KEY_CRED_ACK = "cred_ack"
        private const val KEY_CRED_AUTO = "cred_auto"
        private const val KEY_EPSS = "epss"
        private const val KEY_ACTIVE = "active_checks"
        private const val KEY_TARGET = "last_target"
        private const val KEY_API = "nvd_api_key"
        private const val KEY_YEARS = "years"
        private const val KEY_PARALLEL = "parallelism"
        private const val KEY_TIMEOUT = "port_timeout"
    }
}
