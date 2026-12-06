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

    companion object {
        private const val KEY_API = "nvd_api_key"
        private const val KEY_YEARS = "years"
        private const val KEY_PARALLEL = "parallelism"
        private const val KEY_TIMEOUT = "port_timeout"
    }
}
