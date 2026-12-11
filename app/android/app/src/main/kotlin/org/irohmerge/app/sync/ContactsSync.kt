package org.irohmerge.app.sync

import android.accounts.Account
import android.app.Service
import android.content.AbstractThreadedSyncAdapter
import android.content.ContentProviderClient
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.SyncResult
import android.os.Bundle
import android.provider.ContactsContract
import android.provider.ContactsContract.RawContacts
import android.util.Log
import at.bitfire.synctools.mapping.contacts.ContactReader
import at.bitfire.synctools.mapping.contacts.ContactWriter
import at.bitfire.synctools.storage.contacts.AndroidAddressBook
import at.bitfire.synctools.storage.contacts.AndroidContact
import at.bitfire.synctools.storage.contacts.AndroidContactFactory
import at.bitfire.synctools.storage.contacts.AndroidGroup
import at.bitfire.synctools.storage.contacts.AndroidGroupFactory
import at.bitfire.synctools.vcard.VCardParser
import ezvcard.VCardVersion
import kotlinx.coroutines.runBlocking
import org.irohmerge.app.Native
import org.json.JSONObject
import java.io.StringReader
import java.io.StringWriter
import java.util.UUID

/**
 * Two-way sync between irohmerge's address books and the Android contacts provider.
 *
 * All address books are merged into the one irohmerge account; each raw contact remembers
 * its book (SYNC3), resource name (SOURCE_ID), UID (SYNC1) and the ETag of the version it
 * holds (SYNC2). Local changes are uploaded relative to that version, so changes made on
 * other devices in the meantime are merged rather than overwritten.
 */
object ContactsSync {
    private const val TAG = "irohmerge-contacts"
    private const val COLUMN_BOOK = RawContacts.SYNC3
    private const val DEFAULT_BOOK = "default"
    private const val PRODID = "-//irohmerge//Android//EN"

    private object ContactFactory : AndroidContactFactory<AndroidContact> {
        override fun fromProvider(addressBook: AndroidAddressBook<AndroidContact, out AndroidGroup>, values: ContentValues) =
            AndroidContact(addressBook, values)
    }

    private object GroupFactory : AndroidGroupFactory<AndroidGroup> {
        override fun fromProvider(addressBook: AndroidAddressBook<out AndroidContact, AndroidGroup>, values: ContentValues) =
            AndroidGroup(addressBook, values)
    }

    private fun addressBook(account: Account, provider: ContentProviderClient) =
        AndroidAddressBook(account, provider, ContactFactory, GroupFactory)

    private fun args(book: String) = JSONObject().put("kind", "contacts").put("book", book)

    /** Book of a raw contact (not exposed by AndroidContact). */
    private fun bookOf(provider: ContentProviderClient, ab: AndroidAddressBook<*, *>, id: Long): String =
        provider.query(ab.syncAdapterURI(RawContacts.CONTENT_URI), arrayOf(COLUMN_BOOK), "${RawContacts._ID}=?", arrayOf(id.toString()), null)
            ?.use { if (it.moveToFirst()) it.getString(0) else null } ?: DEFAULT_BOOK

    private fun setMeta(provider: ContentProviderClient, ab: AndroidAddressBook<*, *>, id: Long, values: ContentValues) {
        provider.update(ab.syncAdapterURI(RawContacts.CONTENT_URI), values, "${RawContacts._ID}=?", arrayOf(id.toString()))
    }

    fun sync(account: Account, provider: ContentProviderClient, result: SyncResult) {
        val ab = addressBook(account, provider)

        // 1. Contacts deleted on the phone.
        for (c in ab.queryContacts("${RawContacts.DELETED}=1", null)) {
            val id = c.id ?: continue
            c.fileName?.let { href ->
                try {
                    Native.invoke("davDelete", args(bookOf(provider, ab, id)).put("href", href))
                } catch (e: Exception) {
                    Log.w(TAG, "deleting $href", e)
                    result.stats.numIoExceptions++
                    continue
                }
            }
            c.delete()
            result.stats.numDeletes++
        }

        // 2. Contacts added or changed on the phone.
        for (c in ab.queryContacts("${RawContacts.DIRTY}=1", null)) {
            val id = c.id ?: continue
            try {
                val contact = c.getContact()
                if (contact.uid == null) contact.uid = UUID.randomUUID().toString()
                val href = c.fileName ?: "${UUID.randomUUID()}.vcf"
                val book = bookOf(provider, ab, id)
                val vcard = StringWriter().also {
                    ContactWriter(contact, VCardVersion.V4_0, PRODID).writeVCard(it)
                }.toString()
                val put = JSONObject(args(book).toString())
                    .put("href", href)
                    .put("data", vcard)
                c.eTag?.let { put.put("baseEtag", it) }
                Native.invoke("davPut", put)
                // Clear the ETag so the merged version is downloaded below.
                setMeta(provider, ab, id, ContentValues().apply {
                    put(RawContacts.DIRTY, 0)
                    put(AndroidContact.COLUMN_FILENAME, href)
                    put(AndroidContact.COLUMN_UID, contact.uid)
                    put(AndroidContact.COLUMN_ETAG, "")
                    put(COLUMN_BOOK, book)
                })
                result.stats.numUpdates++
            } catch (e: Exception) {
                Log.w(TAG, "uploading contact $id", e)
                result.stats.numIoExceptions++
            }
        }

        // 3. Changes from irohmerge. Contacts still dirty (their upload failed) are left
        //    alone and retried next time.
        val dirty = ab.queryContacts("${RawContacts.DIRTY}=1", null).mapNotNull { it.fileName }.toSet()
        val local = ab.queryContacts("${RawContacts.DIRTY}=0 AND ${RawContacts.DELETED}=0", null).associateBy { it.fileName }
        val seen = HashSet<String>(dirty)
        val books = Native.array("davBooks", JSONObject().put("kind", "contacts"))
        for (b in 0 until books.length()) {
            val book = books.getJSONObject(b).getString("id")
            val items = Native.array("davItems", args(book))
            for (i in 0 until items.length()) {
                val item = items.getJSONObject(i)
                val href = item.getString("href")
                val etag = item.getString("etag")
                seen += href
                val existing = local[href]
                if (existing != null && existing.eTag == etag) continue
                try {
                    val got = Native.obj("davGet", args(book).put("href", href)) ?: continue
                    val vcard = VCardParser().parse(StringReader(got.getString("data"))).firstOrNull() ?: continue
                    val contact = runBlocking { ContactReader.fromVCard(vcard) }
                    if (existing != null) {
                        existing.eTag = got.getString("etag")
                        existing.update(contact)
                        result.stats.numUpdates++
                    } else {
                        val created = AndroidContact(ab, contact, href, got.getString("etag"))
                        created.add()
                        result.stats.numInserts++
                        created.id?.let { setMeta(provider, ab, it, ContentValues().apply { put(COLUMN_BOOK, book) }) }
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "downloading $href", e)
                    result.stats.numParseExceptions++
                }
            }
        }
        // Deleted elsewhere (and not changed here since).
        for ((href, c) in local) {
            if (href != null && href !in seen) {
                c.delete()
                result.stats.numDeletes++
            }
        }
    }

    /** Remove all contacts of the account from the phone. */
    fun removeAll(context: Context, account: Account) {
        context.contentResolver.delete(
            RawContacts.CONTENT_URI.buildUpon()
                .appendQueryParameter(ContactsContract.CALLER_IS_SYNCADAPTER, "true")
                .appendQueryParameter(RawContacts.ACCOUNT_NAME, account.name)
                .appendQueryParameter(RawContacts.ACCOUNT_TYPE, account.type)
                .build(),
            null, null,
        )
    }
}

class ContactsSyncAdapter(context: Context) : AbstractThreadedSyncAdapter(context, false) {
    override fun onPerformSync(account: Account, extras: Bundle, authority: String, provider: ContentProviderClient, result: SyncResult) {
        try {
            Native.start(context)
            ContactsSync.sync(account, provider, result)
        } catch (e: Exception) {
            Log.e("irohmerge-contacts", "sync failed", e)
            result.stats.numIoExceptions++
        }
    }
}

class ContactsSyncService : Service() {
    private val adapter by lazy { ContactsSyncAdapter(applicationContext) }
    override fun onBind(intent: Intent?) = adapter.syncAdapterBinder
}
