package org.irohmerge.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.provider.Settings
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import org.irohmerge.app.sync.Accounts
import kotlin.concurrent.thread

class MainActivity : FlutterActivity() {
    private var pendingPermission: ((Boolean) -> Unit)? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        // Before the Dart side can start the node.
        Native.attach(this)
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "org.irohmerge/platform").setMethodCallHandler { call, result ->
            when (call.method) {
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
                            Accounts.setEnabled(this, kind, enabled)
                            runOnUiThread { result.success(Accounts.isEnabled(this, kind)) }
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

    private fun hasAllFilesAccess() =
        if (Build.VERSION.SDK_INT >= 30) Environment.isExternalStorageManager()
        else checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED

    private fun requestAllFilesAccess() {
        if (Build.VERSION.SDK_INT >= 30) {
            startActivity(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$packageName")))
        } else {
            requestPermissions(arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE, Manifest.permission.WRITE_EXTERNAL_STORAGE), 3)
        }
    }
}
