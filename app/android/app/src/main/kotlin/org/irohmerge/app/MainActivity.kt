package org.irohmerge.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.OpenableColumns
import android.provider.Settings
import android.util.Log
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import org.irohmerge.app.sync.Accounts
import kotlin.concurrent.thread

class MainActivity : FlutterActivity() {
    private var pendingPermission: ((Boolean) -> Unit)? = null
    private var channel: MethodChannel? = null
    /** Copies of files shared from other apps, waiting for the Dart side. */
    private val shared = mutableListOf<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) receiveShare(intent)
    }

    override fun onResume() {
        super.onResume()
        // The user may have just granted (or revoked) "All files access" in the settings.
        Native.recordStorageAccess(this)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        receiveShare(intent)
    }

    /** Copy files shared with "Share → irohmerge" so they can be sent (content URIs are only
     * readable for a while, and by this app). */
    private fun receiveShare(intent: Intent?) {
        val uris: List<Uri> = when (intent?.action) {
            Intent.ACTION_SEND -> listOfNotNull(
                if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                else @Suppress("DEPRECATION") intent.getParcelableExtra(Intent.EXTRA_STREAM)
            )
            Intent.ACTION_SEND_MULTIPLE ->
                (if (Build.VERSION.SDK_INT >= 33) intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
                else @Suppress("DEPRECATION") intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM)) ?: emptyList()
            else -> return
        }
        val text = intent.getStringExtra(Intent.EXTRA_TEXT)
        if (uris.isEmpty() && text == null) return
        val subject = intent.getStringExtra(Intent.EXTRA_SUBJECT)
        thread(name = "irohmerge-share") {
            val copies = mutableListOf<String>()
            for (uri in uris) {
                // Only content shared by another app. A file:// URI would be read with this
                // app's own permissions, which would let any app send irohmerge's private
                // files (keys, database) to a paired device.
                if (uri.scheme != "content") {
                    Log.w("irohmerge", "ignoring shared $uri: not a content URI")
                    continue
                }
                try {
                    copies.add(copyShared(uri))
                } catch (e: Exception) {
                    Log.w("irohmerge", "can't read shared $uri", e)
                }
            }
            // Shared text (e.g. a link) without a file: send it as a text file.
            if (uris.isEmpty() && text != null) {
                val name = (subject ?: "Shared text").replace(Regex("[/\\\\:*?\"<>|]"), "_").take(80) + ".txt"
                val f = java.io.File(outboxDir(), name)
                f.writeText(text)
                copies.add(f.absolutePath)
            }
            synchronized(shared) { shared.addAll(copies) }
            runOnUiThread { channel?.invokeMethod("shared", null) }
        }
    }

    private fun outboxDir(): java.io.File {
        val dir = java.io.File(cacheDir, "outbox/${System.nanoTime()}")
        dir.mkdirs()
        return dir
    }

    private fun copyShared(uri: Uri): String {
        var name: String? = null
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) name = c.getString(0)
        }
        val safe = (name ?: uri.lastPathSegment ?: "file").substringAfterLast('/').ifEmpty { "file" }
        val out = java.io.File(outboxDir(), safe)
        contentResolver.openInputStream(uri)!!.use { input -> out.outputStream().use { input.copyTo(it) } }
        return out.absolutePath
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        // Before the Dart side can start the node.
        Native.attach(this)
        super.configureFlutterEngine(flutterEngine)
        val ch = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "org.irohmerge/platform")
        channel = ch
        ch.setMethodCallHandler { call, result ->
            when (call.method) {
                "takeSharedFiles" -> result.success(synchronized(shared) { shared.toList().also { shared.clear() } })
                "startService" -> {
                    requestNotifications()
                    SyncService.start(this)
                    result.success(null)
                }
                "rememberKey" -> {
                    val key = call.argument<ByteArray>("key")!!
                    VaultKeyStore.remember(this, key)
                    key.fill(0)
                    result.success(null)
                }
                "forgetKey" -> {
                    VaultKeyStore.forget(this)
                    result.success(null)
                }
                "hasRememberedKey" -> result.success(VaultKeyStore.has(this))
                "hasAllFilesAccess" -> result.success(hasAllFilesAccess())
                "requestAllFilesAccess" -> {
                    requestAllFilesAccess()
                    result.success(null)
                }
                "ignoresBatteryOptimizations" ->
                    result.success(getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName))
                "requestIgnoreBatteryOptimizations" -> {
                    startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")))
                    result.success(null)
                }
                "systemSyncEnabled" -> result.success(Accounts.isEnabled(this, call.argument<String>("kind")!!))
                "setSystemSync" -> {
                    val kind = call.argument<String>("kind")!!
                    val enabled = call.argument<Boolean>("enabled")!!
                    val apply = {
                        // Removing synced data can take a moment; keep it off the UI thread.
                        thread {
                            try {
                                Accounts.setEnabled(this, kind, enabled)
                                runOnUiThread { result.success(Accounts.isEnabled(this, kind)) }
                            } catch (e: Exception) {
                                // E.g. the contacts/calendar permission was revoked meanwhile.
                                Log.w("irohmerge", "changing $kind sync", e)
                                runOnUiThread { result.error("sync", e.message ?: e.toString(), null) }
                            }
                        }
                    }
                    if (!enabled) {
                        apply()
                    } else {
                        withPermissions(syncPermissions(kind)) { granted ->
                            if (granted) apply() else result.success(false)
                        }
                    }
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun syncPermissions(kind: String) = when (kind) {
        "contacts" -> arrayOf(Manifest.permission.READ_CONTACTS, Manifest.permission.WRITE_CONTACTS)
        else -> arrayOf(Manifest.permission.READ_CALENDAR, Manifest.permission.WRITE_CALENDAR)
    }

    private fun withPermissions(permissions: Array<String>, then: (Boolean) -> Unit) {
        if (permissions.all { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }) {
            then(true)
            return
        }
        pendingPermission = then
        requestPermissions(permissions, 1)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == 1) {
            pendingPermission?.invoke(grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED })
            pendingPermission = null
        }
    }

    private fun requestNotifications() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
        }
    }

    private fun hasAllFilesAccess() = Native.hasAllFilesAccess(this)

    private fun requestAllFilesAccess() {
        if (Build.VERSION.SDK_INT >= 30) {
            startActivity(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$packageName")))
        } else {
            requestPermissions(arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE, Manifest.permission.WRITE_EXTERNAL_STORAGE), 3)
        }
    }
}
