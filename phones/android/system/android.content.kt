package android.content

import android.net.Uri
import java.io.File
import java.util.TreeMap

class Context(val filesDir: File) {
    val dataDir = filesDir
    val cacheDir = filesDir
    val contentResolver = ContentResolver()
    fun openFileOutput(name: String, mode: Int) = File(filesDir, name).outputStream()
    fun getString(id: Int, vararg with: Any) = "$id"
    fun registerReceiver(receiver: BroadcastReceiver, filter: IntentFilter) = Unit

    companion object {
        const val MODE_PRIVATE = 0
    }
}

class ContentResolver {
    fun openInputStream(uri: Uri) = File(uri.text).inputStream()
    fun openOutputStream(uri: Uri) = File(uri.text).outputStream()
}

abstract class BroadcastReceiver {
    abstract fun onReceive(context: Context, intent: Intent)
}
class IntentFilter(action: String)
class Intent {
    companion object {
        const val ACTION_SCREEN_ON = "android.intent.action.SCREEN_ON"
    }
}

/** Written at once. */
class SharedPreferences(before: Map<String, Any> = emptyMap()) {
    val all = TreeMap(before)
    private fun put(key: String, value: Any?) {
        if (value == null) all.remove(key) else all[key] = value
    }

    fun contains(key: String) = all.containsKey(key)
    fun getBoolean(key: String, other: Boolean) = all[key] as Boolean? ?: other
    fun getInt(key: String, other: Int) = all[key] as Int? ?: other
    fun getLong(key: String, other: Long) = all[key] as Long? ?: other
    fun getString(key: String, other: String?) = all[key] as String? ?: other
    fun getStringSet(key: String, other: Set<String>?) = all[key] as Set<String>? ?: other
    fun remove(key: String) = put(key, null)
    fun putBoolean(key: String, value: Boolean) = put(key, value)
    fun putInt(key: String, value: Int) = put(key, value)
    fun putLong(key: String, value: Long) = put(key, value)
    fun putString(key: String, value: String?) = put(key, value)
    fun putStringSet(key: String, value: Set<String>?) = put(key, value)
}
