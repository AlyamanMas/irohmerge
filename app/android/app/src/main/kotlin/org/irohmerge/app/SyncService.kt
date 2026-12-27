package org.irohmerge.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.provider.CalendarContract
import android.provider.ContactsContract
import android.util.Log
import org.irohmerge.app.sync.Accounts
import org.json.JSONObject
import kotlin.concurrent.thread

/**
 * Keeps irohmerge running in the background: starts the Rust node, shows the required
 * notification and asks Android to sync the system contacts/calendars when they change on
 * another device.
 */
class SyncService : Service() {
    companion object {
        private const val TAG = "irohmerge"
        private const val CHANNEL = "sync"
        private const val FILES_CHANNEL = "files"
        private const val NOTIFICATION_ID = 1

        fun start(context: Context) {
            val intent = Intent(context, SyncService::class.java)
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent) else context.startService(intent)
        }
    }

    @Volatile private var running = false
    private var nextFileNotification = 1000

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL, getString(R.string.channel_sync), NotificationManager.IMPORTANCE_MIN)
            )
            nm.createNotificationChannel(
                NotificationChannel(FILES_CHANNEL, getString(R.string.channel_files), NotificationManager.IMPORTANCE_DEFAULT)
            )
        }
        val notification = notification(getString(R.string.sync_starting))
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!running) {
            running = true
            thread(name = "irohmerge-start") {
                try {
                    Native.start(this)
                    update()
                    thread(name = "irohmerge-files", isDaemon = true) { watchReceived() }
                    watchChanges()
                } catch (e: Exception) {
                    Log.e(TAG, "starting irohmerge failed", e)
                    running = false
                }
            }
            thread(name = "irohmerge-status", isDaemon = true) {
                while (running) {
                    Thread.sleep(15_000)
                    update()
                }
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        running = false
        super.onDestroy()
    }

    private fun notification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL) else Notification.Builder(this)
        return builder
            .setSmallIcon(R.drawable.ic_sync)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
    }

    private fun update() {
        val text = try {
            val s = Native.obj("status") ?: return
            val n = s.optInt("connected")
            resources.getQuantityString(R.plurals.connected_devices, n, n)
        } catch (e: Exception) {
            return
        }
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(text))
    }

    /** Show a notification when files arrive from another device. */
    private fun watchReceived() {
        while (running) {
            val files = try {
                Native.array("waitForReceived", JSONObject().put("timeoutMs", 60_000))
            } catch (e: Exception) {
                Thread.sleep(5_000)
                continue
            }
            if (files.length() == 0) continue
            val first = files.getJSONObject(0)
            val from = first.optString("from").ifEmpty { getString(R.string.another_device) }
            val title = if (files.length() == 1) {
                getString(R.string.received_file, first.optString("name"), from)
            } else {
                resources.getQuantityString(R.plurals.received_files, files.length(), files.length(), from)
            }
            val text = if (files.length() == 1) first.optString("path") else
                (0 until files.length()).joinToString(", ") { files.getJSONObject(it).optString("name") }
            val open = PendingIntent.getActivity(
                this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
            )
            val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, FILES_CHANNEL) else Notification.Builder(this)
            val n = builder
                .setSmallIcon(R.drawable.ic_sync)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text))
                .setContentIntent(open)
                .setAutoCancel(true)
                .build()
            getSystemService(NotificationManager::class.java).notify(nextFileNotification++, n)
        }
    }

    /** Ask Android to run our sync adapters whenever contacts/calendars change remotely. */
    private fun watchChanges() {
        while (running) {
            val changed = try {
                Native.array("waitForChange", JSONObject().put("timeoutMs", 60_000))
            } catch (e: Exception) {
                Thread.sleep(5_000)
                continue
            }
            val account = Accounts.existing(this) ?: continue
            val extras = Bundle().apply { putBoolean(ContentResolver.SYNC_EXTRAS_EXPEDITED, true) }
            for (i in 0 until changed.length()) {
                when (changed.getString(i)) {
                    "contacts" -> if (ContentResolver.getSyncAutomatically(account, ContactsContract.AUTHORITY))
                        ContentResolver.requestSync(account, ContactsContract.AUTHORITY, extras)
                    "calendars" -> if (ContentResolver.getSyncAutomatically(account, CalendarContract.AUTHORITY))
                        ContentResolver.requestSync(account, CalendarContract.AUTHORITY, extras)
                }
            }
        }
    }
}

/** Starts the service after a reboot or an app update. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            try {
                SyncService.start(context)
            } catch (e: Exception) {
                // Android may refuse background starts; the app starts it when opened.
                Log.w("irohmerge", "could not start the sync service", e)
            }
        }
    }
}
