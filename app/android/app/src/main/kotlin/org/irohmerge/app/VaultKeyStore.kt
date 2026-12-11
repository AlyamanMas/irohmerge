package org.irohmerge.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Remembers the password vault key, encrypted with an AES-256-GCM key that lives in the
 * Android Keystore (hardware-backed where available) and never leaves it. This lets the
 * background service unlock the vault after a reboot.
 */
object VaultKeyStore {
    private const val ALIAS = "irohmerge-vault-wrap"
    private const val PREFS = "vault-key"
    private const val PREF_KEY = "wrapped"

    private fun wrappingKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    /** [key] is the raw vault key. */
    fun remember(context: Context, key: ByteArray) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, wrappingKey())
        val sealed = cipher.iv + cipher.doFinal(key)
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(PREF_KEY, Base64.encodeToString(sealed, Base64.NO_WRAP))
            .apply()
    }

    /** The remembered vault key as hex, or null. */
    fun load(context: Context): String? {
        val stored = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(PREF_KEY, null) ?: return null
        return try {
            val sealed = Base64.decode(stored, Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, wrappingKey(), GCMParameterSpec(128, sealed.copyOfRange(0, 12)))
            val key = cipher.doFinal(sealed.copyOfRange(12, sealed.size))
            val hex = key.joinToString("") { "%02x".format(it) }
            key.fill(0)
            hex
        } catch (e: Exception) {
            null
        }
    }

    fun has(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).contains(PREF_KEY)

    fun forget(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove(PREF_KEY).apply()
    }
}
