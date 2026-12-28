package org.irohmerge.app

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * The Rust core (libirohmerge_ffi.so). The same library also backs the Flutter UI, so both
 * share one running node.
 *
 * There is a single native method taking a method name and JSON arguments and returning
 * `{"ok": result}` or `{"err": message}`.
 */
object Native {
    init {
        System.loadLibrary("irohmerge_ffi")
    }

    @JvmStatic
    private external fun call(method: String, args: String): String

    /** Lets the Rust core use JNI (e.g. to read the DNS configuration). Idempotent. */
    @JvmStatic
    private external fun init(context: Context)

    fun attach(context: Context) = init(context.applicationContext)

    class RustException(message: String) : Exception(message)

    /** Calls [method]; returns the result (JSONObject, JSONArray, String, Boolean, null...). */
    fun invoke(method: String, args: JSONObject = JSONObject()): Any? {
        val reply = JSONObject(call(method, args.toString()))
        if (reply.has("err")) throw RustException(reply.getString("err"))
        return if (reply.isNull("ok")) null else reply.get("ok")
    }

    fun obj(method: String, args: JSONObject = JSONObject()) = invoke(method, args) as? JSONObject
    fun array(method: String, args: JSONObject = JSONObject()) = invoke(method, args) as? JSONArray ?: JSONArray()

    /** Must match the Flutter side (`getApplicationSupportDirectory()/irohmerge`). */
    fun dataDir(context: Context) = File(context.filesDir, "irohmerge").absolutePath

    /** Whether the app may see every file in shared storage ("All files access"). */
    fun hasAllFilesAccess(context: Context): Boolean =
        if (android.os.Build.VERSION.SDK_INT >= 30) android.os.Environment.isExternalStorageManager()
        else context.checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED

    /**
     * Tell the Rust side whether it may see every file in shared storage. Without it, files
     * of other apps are hidden from listings, so the notes folder and KeePass file there are
     * not synced (they would look deleted). Must match `STORAGE_ACCESS_FILE` in the app crate.
     */
    fun recordStorageAccess(context: Context) {
        try {
            val dir = File(dataDir(context)).apply { mkdirs() }
            File(dir, "storage-access").writeText(if (hasAllFilesAccess(context)) "granted" else "denied")
        } catch (e: Exception) {
            android.util.Log.w("irohmerge", "recording storage access", e)
        }
    }

    fun start(context: Context) {
        attach(context)
        recordStorageAccess(context)
        invoke("start", JSONObject().put("dataDir", dataDir(context)).put("defaultName", "Android phone"))
        // Unlock the password vault with a remembered key, if any.
        VaultKeyStore.load(context)?.let { key ->
            try {
                if (obj("unlockWithKey", JSONObject().put("key", key))?.optBoolean("wrongKey") == true) {
                    // The vault was reset or set up again; drop the stale key.
                    VaultKeyStore.forget(context)
                }
            } catch (e: RustException) {
                // Something passing (e.g. the node restarting): keep the key, try next time.
                android.util.Log.w("irohmerge", "unlocking with the remembered key: ${e.message}")
            }
        }
    }
}
