package org.irohmerge.app.sync

import android.accounts.AbstractAccountAuthenticator
import android.accounts.Account
import android.accounts.AccountAuthenticatorResponse
import android.accounts.AccountManager
import android.app.Service
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.provider.CalendarContract
import android.provider.ContactsContract
import org.irohmerge.app.R

/**
 * The single "irohmerge" account that system contacts and calendars synced by irohmerge
 * belong to. It has no credentials; it only exists so Android runs our sync adapters.
 */
object Accounts {
    fun type(context: Context) = context.getString(R.string.account_type)

    fun existing(context: Context): Account? =
        AccountManager.get(context).getAccountsByType(type(context)).firstOrNull()

    fun ensure(context: Context): Account {
        existing(context)?.let { return it }
        val account = Account(context.getString(R.string.account_name), type(context))
        AccountManager.get(context).addAccountExplicitly(account, null, null)
        return account
    }

    fun authority(kind: String) = when (kind) {
        "contacts" -> ContactsContract.AUTHORITY
        "calendars" -> CalendarContract.AUTHORITY
        else -> throw IllegalArgumentException(kind)
    }

    fun isEnabled(context: Context, kind: String): Boolean {
        val account = existing(context) ?: return false
        val authority = authority(kind)
        return ContentResolver.getIsSyncable(account, authority) > 0 &&
            ContentResolver.getSyncAutomatically(account, authority)
    }

    /** Turn system sync for "contacts" or "calendars" on or off. Turning it off removes the
     *  synced copies from the phone (the data stays in irohmerge). */
    fun setEnabled(context: Context, kind: String, enabled: Boolean) {
        val account = ensure(context)
        val authority = authority(kind)
        ContentResolver.setIsSyncable(account, authority, if (enabled) 1 else 0)
        ContentResolver.setSyncAutomatically(account, authority, enabled)
        if (enabled) {
            // A periodic sync as a safety net; changes trigger syncs right away.
            ContentResolver.addPeriodicSync(account, authority, Bundle.EMPTY, 6 * 3600L)
            ContentResolver.requestSync(account, authority, Bundle().apply {
                putBoolean(ContentResolver.SYNC_EXTRAS_MANUAL, true)
                putBoolean(ContentResolver.SYNC_EXTRAS_EXPEDITED, true)
            })
        } else {
            ContentResolver.removePeriodicSync(account, authority, Bundle.EMPTY)
            when (kind) {
                "contacts" -> ContactsSync.removeAll(context, account)
                "calendars" -> CalendarSync.removeAll(context, account)
            }
        }
    }
}

/** Accounts can't be added from the system settings; the app manages them. */
class Authenticator(private val context: Context) : AbstractAccountAuthenticator(context) {
    override fun editProperties(r: AccountAuthenticatorResponse?, accountType: String?) = null
    override fun addAccount(
        r: AccountAuthenticatorResponse?, accountType: String?, authTokenType: String?,
        requiredFeatures: Array<out String>?, options: Bundle?,
    ): Bundle = Bundle().apply {
        putParcelable(AccountManager.KEY_INTENT, context.packageManager.getLaunchIntentForPackage(context.packageName))
    }
    override fun confirmCredentials(r: AccountAuthenticatorResponse?, account: Account?, options: Bundle?) = null
    override fun getAuthToken(r: AccountAuthenticatorResponse?, account: Account?, authTokenType: String?, options: Bundle?) = null
    override fun getAuthTokenLabel(authTokenType: String?) = null
    override fun updateCredentials(r: AccountAuthenticatorResponse?, account: Account?, authTokenType: String?, options: Bundle?) = null
    override fun hasFeatures(r: AccountAuthenticatorResponse?, account: Account?, features: Array<out String>?) =
        Bundle().apply { putBoolean(AccountManager.KEY_BOOLEAN_RESULT, false) }
}

class AuthenticatorService : Service() {
    private val authenticator by lazy { Authenticator(this) }
    override fun onBind(intent: Intent?) = authenticator.iBinder
}
