package dev.mxwq.pass.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class KeystoreVaultCrypto(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128

        private const val BIOMETRIC_KEY_ALIAS = "pass_biometric_vault_key_v1"
        private const val SYNC_TOKEN_KEY_ALIAS = "pass_sync_token_key_v1"

        private const val PREFS_NAME = "pass_keystore_blobs"
        private const val KEY_VAULT_CT = "vault_key_ct"
        private const val KEY_VAULT_IV = "vault_key_iv"
        private const val KEY_SYNC_CT = "sync_token_ct"
        private const val KEY_SYNC_IV = "sync_token_iv"
    }

    // MARK: - Biometric-protected vault key (user auth required, invalidated on new biometrics)

    fun hasBiometricVaultKey(): Boolean {
        val ct = prefs.getString(KEY_VAULT_CT, null)
        val iv = prefs.getString(KEY_VAULT_IV, null)
        return !ct.isNullOrEmpty() && !iv.isNullOrEmpty() && getKey(BIOMETRIC_KEY_ALIAS) != null
    }

    fun createBiometricEncryptCipher(): Cipher {
        deleteKey(BIOMETRIC_KEY_ALIAS)
        val key = generateBiometricKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return cipher
    }

    /**
     * Returns an initialized decryption cipher for BiometricPrompt.CryptoObject,
     * or null if no key is stored or if biometric enrollment changed (key invalidated).
     */
    fun createBiometricDecryptCipher(): Cipher? {
        val ivB64 = prefs.getString(KEY_VAULT_IV, null) ?: return null
        val key = getKey(BIOMETRIC_KEY_ALIAS) ?: return null
        return try {
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher
        } catch (_: KeyPermanentlyInvalidatedException) {
            clearBiometricVaultKey()
            null
        } catch (_: Exception) {
            clearBiometricVaultKey()
            null
        }
    }

    fun saveEncryptedVaultKey(rawVaultKey: ByteArray, authenticatedEncryptCipher: Cipher) {
        try {
            val encrypted = authenticatedEncryptCipher.doFinal(rawVaultKey)
            val iv = authenticatedEncryptCipher.iv
            prefs.edit()
                .putString(KEY_VAULT_CT, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                .putString(KEY_VAULT_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                .apply()
        } finally {
            Arrays.fill(rawVaultKey, 0)
        }
    }

    fun decryptVaultKey(authenticatedDecryptCipher: Cipher): ByteArray {
        val ctB64 = prefs.getString(KEY_VAULT_CT, null)
            ?: throw IllegalStateException("No encrypted biometric vault key stored")
        val ct = Base64.decode(ctB64, Base64.NO_WRAP)
        return authenticatedDecryptCipher.doFinal(ct)
    }

    fun clearBiometricVaultKey() {
        prefs.edit()
            .remove(KEY_VAULT_CT)
            .remove(KEY_VAULT_IV)
            .apply()
        deleteKey(BIOMETRIC_KEY_ALIAS)
    }

    // MARK: - Sync Bearer Token (Keystore-encrypted, no per-use biometry prompt)

    fun hasSyncToken(): Boolean {
        return !prefs.getString(KEY_SYNC_CT, null).isNullOrEmpty() &&
            !prefs.getString(KEY_SYNC_IV, null).isNullOrEmpty()
    }

    fun saveSyncToken(token: String) {
        val trimmed = token.trim()
        require(trimmed.isNotEmpty()) { "Sync token cannot be empty" }
        val key = getOrCreateSyncTokenKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val raw = trimmed.toByteArray(Charsets.UTF_8)
        try {
            val ct = cipher.doFinal(raw)
            val iv = cipher.iv
            prefs.edit()
                .putString(KEY_SYNC_CT, Base64.encodeToString(ct, Base64.NO_WRAP))
                .putString(KEY_SYNC_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                .apply()
        } finally {
            Arrays.fill(raw, 0)
        }
    }

    fun loadSyncToken(): String? {
        val ctB64 = prefs.getString(KEY_SYNC_CT, null) ?: return null
        val ivB64 = prefs.getString(KEY_SYNC_IV, null) ?: return null
        val key = getKey(SYNC_TOKEN_KEY_ALIAS) ?: return null
        return try {
            val ct = Base64.decode(ctB64, Base64.NO_WRAP)
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            val plain = cipher.doFinal(ct)
            try {
                String(plain, Charsets.UTF_8)
            } finally {
                Arrays.fill(plain, 0)
            }
        } catch (_: Exception) {
            null
        }
    }

    fun clearSyncToken() {
        prefs.edit()
            .remove(KEY_SYNC_CT)
            .remove(KEY_SYNC_IV)
            .apply()
        deleteKey(SYNC_TOKEN_KEY_ALIAS)
    }

    private fun generateBiometricKey(): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            BIOMETRIC_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    private fun getOrCreateSyncTokenKey(): SecretKey {
        getKey(SYNC_TOKEN_KEY_ALIAS)?.let { return it }
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            SYNC_TOKEN_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    private fun getKey(alias: String): SecretKey? {
        return try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            ks.getKey(alias, null) as? SecretKey
        } catch (_: Exception) {
            null
        }
    }

    private fun deleteKey(alias: String) {
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias)
            }
        } catch (_: Exception) {
        }
    }
}
