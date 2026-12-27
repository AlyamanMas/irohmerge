package org.irohmerge.app.sync

import android.accounts.Account
import android.app.Service
import android.content.AbstractThreadedSyncAdapter
import android.content.ContentProviderClient
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.SyncResult
import android.graphics.Color
import android.os.Bundle
import android.provider.CalendarContract
import android.provider.CalendarContract.Calendars
import android.provider.CalendarContract.Events
import android.util.Log
import at.bitfire.synctools.icalendar.CalendarUidSplitter
import at.bitfire.synctools.icalendar.ICalendarGenerator
import at.bitfire.synctools.icalendar.ICalendarParser
import at.bitfire.synctools.mapping.calendar.AndroidEventBuilder
import at.bitfire.synctools.mapping.calendar.AndroidEventHandler
import at.bitfire.synctools.mapping.calendar.DefaultProdIdGenerator
import at.bitfire.synctools.storage.calendar.AndroidCalendar
import at.bitfire.synctools.storage.calendar.AndroidCalendarProvider
import at.bitfire.synctools.storage.calendar.AndroidRecurringCalendar
import at.bitfire.synctools.storage.calendar.EventsContract
import net.fortuna.ical4j.model.Component
import net.fortuna.ical4j.model.component.VEvent
import org.irohmerge.app.Native
import org.json.JSONObject
import java.io.StringReader
import java.io.StringWriter
import java.util.UUID

/**
 * Two-way sync between irohmerge calendars and the Android calendar provider: one Android
 * calendar per irohmerge calendar (Calendars.NAME holds the calendar id). Events remember
 * their resource name (_SYNC_ID) and the ETag of the version they hold, and local changes
 * are uploaded relative to that version. Tasks (VTODO) are not shown on Android.
 */
object CalendarSync {
    private const val TAG = "irohmerge-calendar"
    private const val PRODID = "-//irohmerge//Android//EN"

    private fun args(book: String) = JSONObject().put("kind", "calendars").put("book", book)

    private fun color(c: String?): Int = try {
        if (c != null) Color.parseColor(c.take(7)) else 0xFF3F6CC4.toInt()
    } catch (e: IllegalArgumentException) {
        0xFF3F6CC4.toInt()
    }

    private fun calendarValues(account: Account, id: String, name: String, color: String?) = ContentValues().apply {
        put(Calendars.NAME, id)
        put(Calendars.CALENDAR_DISPLAY_NAME, name)
        put(Calendars.CALENDAR_COLOR, color(color))
        put(Calendars.CALENDAR_ACCESS_LEVEL, Calendars.CAL_ACCESS_OWNER)
        put(Calendars.OWNER_ACCOUNT, account.name)
        put(Calendars.SYNC_EVENTS, 1)
        put(Calendars.VISIBLE, 1)
        put(Calendars.ALLOWED_REMINDERS, "${CalendarContract.Reminders.METHOD_DEFAULT},${CalendarContract.Reminders.METHOD_ALERT},${CalendarContract.Reminders.METHOD_EMAIL}")
        put(Calendars.ALLOWED_AVAILABILITY, "${Events.AVAILABILITY_BUSY},${Events.AVAILABILITY_FREE},${Events.AVAILABILITY_TENTATIVE}")
        put(Calendars.ALLOWED_ATTENDEE_TYPES, "${CalendarContract.Attendees.TYPE_NONE},${CalendarContract.Attendees.TYPE_OPTIONAL},${CalendarContract.Attendees.TYPE_REQUIRED},${CalendarContract.Attendees.TYPE_RESOURCE}")
    }

    fun sync(account: Account, client: ContentProviderClient, result: SyncResult) {
        val provider = AndroidCalendarProvider(account, client)

        // Calendars: create/update one per irohmerge calendar, remove those that are gone.
        val books = Native.array("davBooks", JSONObject().put("kind", "calendars"))
        val existing = provider.findCalendars().associateBy { it.name }
        val wanted = HashSet<String>()
        for (b in 0 until books.length()) {
            val book = books.getJSONObject(b)
            val id = book.getString("id")
            wanted += id
            val values = calendarValues(account, id, book.optString("name", id), book.optString("color").ifEmpty { null })
            val calendar = existing[id]?.also {
                values.remove(Calendars.VISIBLE) // keep the user's choice
                provider.updateCalendar(it.id, values)
            } ?: provider.createAndGetCalendar(values)
            try {
                syncCalendar(account, calendar, id, result)
            } catch (e: Exception) {
                Log.w(TAG, "syncing calendar $id", e)
                result.stats.numIoExceptions++
            }
        }
        for ((name, cal) in existing) {
            if (name !in wanted) provider.deleteCalendar(cal.id)
        }
    }

    private fun syncCalendar(account: Account, calendar: AndroidCalendar, book: String, result: SyncResult) {
        val recurring = AndroidRecurringCalendar(calendar)
        // Changes to single occurrences mark their main event dirty.
        recurring.processDeletedExceptions()
        recurring.processDirtyExceptions()

        // 1. Events deleted on the phone.
        val deleted = mutableListOf<Pair<Long, String?>>()
        calendar.iterateEventRows(arrayOf(Events._ID, Events._SYNC_ID), "${Events.DELETED}=1 AND ${Events.ORIGINAL_ID} IS NULL", null) {
            deleted += it.getAsLong(Events._ID) to it.getAsString(Events._SYNC_ID)
        }
        for ((id, href) in deleted) {
            try {
                if (href != null) Native.invoke("davDelete", args(book).put("href", href))
                recurring.deleteEventAndExceptions(id)
                result.stats.numDeletes++
            } catch (e: Exception) {
                Log.w(TAG, "deleting event $id", e)
                result.stats.numIoExceptions++
            }
        }

        // 2. Events added or changed on the phone (deletions whose upload failed above are
        //    retried next time, not uploaded as changes).
        val handler = AndroidEventHandler(account.name, DefaultProdIdGenerator(PRODID))
        recurring.iterateEventAndExceptions("${Events.DIRTY}=1 AND ${Events.DELETED}=0 AND ${Events.ORIGINAL_ID} IS NULL", null) { ee ->
            val id = ee.main.entityValues.getAsLong(Events._ID)
            try {
                val href = ee.main.entityValues.getAsString(Events._SYNC_ID) ?: "${UUID.randomUUID()}.ics"
                val baseEtag = ee.main.entityValues.getAsString(EventsContract.COLUMN_ETAG)
                val mapped = handler.mapToVEvents(ee)
                val ics = StringWriter().also { ICalendarGenerator().write(mapped.associatedEvents, it) }.toString()
                val put = JSONObject(args(book).toString()).put("href", href).put("data", ics)
                if (!baseEtag.isNullOrEmpty()) put.put("baseEtag", baseEtag)
                Native.invoke("davPut", put)
                calendar.updateEventRow(id, ContentValues().apply {
                    put(Events.DIRTY, 0)
                    put(Events._SYNC_ID, href)
                    put(EventsContract.COLUMN_ETAG, "") // download the merged version below
                    if (mapped.generatedUid) put(Events.UID_2445, mapped.uid)
                })
                result.stats.numUpdates++
            } catch (e: Exception) {
                Log.w(TAG, "uploading event $id", e)
                result.stats.numIoExceptions++
            }
        }

        // 3. Changes from irohmerge. Events still dirty (upload failed) are left alone.
        data class Local(val id: Long, val etag: String?, val dirty: Boolean)
        val local = HashMap<String, Local>()
        calendar.iterateEventRows(
            arrayOf(Events._ID, Events._SYNC_ID, EventsContract.COLUMN_ETAG, Events.DIRTY),
            "${Events.ORIGINAL_ID} IS NULL AND ${Events._SYNC_ID} IS NOT NULL", null,
        ) {
            local[it.getAsString(Events._SYNC_ID)] = Local(
                it.getAsLong(Events._ID), it.getAsString(EventsContract.COLUMN_ETAG), (it.getAsInteger(Events.DIRTY) ?: 0) != 0,
            )
        }
        val seen = HashSet<String>()
        val items = Native.array("davItems", args(book))
        for (i in 0 until items.length()) {
            val item = items.getJSONObject(i)
            val href = item.getString("href")
            seen += href
            val mine = local[href]
            if (mine != null && (mine.dirty || mine.etag == item.getString("etag"))) continue
            try {
                val got = Native.obj("davGet", args(book).put("href", href)) ?: continue
                val parsed = ICalendarParser().parse(StringReader(got.getString("data")))
                val events = CalendarUidSplitter<VEvent>().associateByUid(parsed, Component.VEVENT).values.firstOrNull()
                if (events == null) {
                    // Not an event (e.g. a task): not shown in the Android calendar.
                    if (mine != null) recurring.deleteEventAndExceptions(mine.id)
                    continue
                }
                val ee = AndroidEventBuilder(calendar, href, got.getString("etag"), null, 0).build(events)
                if (mine != null) {
                    recurring.updateEventAndExceptions(mine.id, ee)
                    result.stats.numUpdates++
                } else {
                    recurring.addEventAndExceptions(ee)
                    result.stats.numInserts++
                }
            } catch (e: Exception) {
                Log.w(TAG, "downloading $href", e)
                result.stats.numParseExceptions++
            }
        }
        for ((href, mine) in local) {
            if (href !in seen && !mine.dirty) {
                recurring.deleteEventAndExceptions(mine.id)
                result.stats.numDeletes++
            }
        }
    }

    /** Remove all calendars of the account from the phone. */
    fun removeAll(context: Context, account: Account) {
        context.contentResolver.delete(
            Calendars.CONTENT_URI.buildUpon()
                .appendQueryParameter(CalendarContract.CALLER_IS_SYNCADAPTER, "true")
                .appendQueryParameter(Calendars.ACCOUNT_NAME, account.name)
                .appendQueryParameter(Calendars.ACCOUNT_TYPE, account.type)
                .build(),
            "${Calendars.ACCOUNT_NAME}=? AND ${Calendars.ACCOUNT_TYPE}=?",
            arrayOf(account.name, account.type),
        )
    }
}

class CalendarSyncAdapter(context: Context) : AbstractThreadedSyncAdapter(context, false) {
    override fun onPerformSync(account: Account, extras: Bundle, authority: String, provider: ContentProviderClient, result: SyncResult) {
        try {
            Native.start(context)
            CalendarSync.sync(account, provider, result)
        } catch (e: Exception) {
            Log.e("irohmerge-calendar", "sync failed", e)
            result.stats.numIoExceptions++
        }
    }
}

class CalendarSyncService : Service() {
    private val adapter by lazy { CalendarSyncAdapter(applicationContext) }
    override fun onBind(intent: Intent?) = adapter.syncAdapterBinder
}
