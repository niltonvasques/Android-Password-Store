/*
 * Copyright © 2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.util.crypto

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import androidx.activity.ComponentActivity
import androidx.core.content.IntentCompat
import app.passwordstore.R
import app.passwordstore.crypto.PGPIdentifier
import app.passwordstore.util.coroutines.DispatcherProvider
import app.passwordstore.util.extensions.wipe
import app.passwordstore.util.git.sshj.OpenKeychainInteraction
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.openintents.openpgp.IOpenPgpService2
import org.openintents.openpgp.OpenPgpDecryptionResult
import org.openintents.openpgp.OpenPgpError
import org.openintents.openpgp.util.OpenPgpApi

/**
 * Uses the external provider, PGPony, for all key operations; no private key or passphrase is
 * imported. PGPony speaks OpenKeychain's OpenPGP API and also supports post-quantum keys. Git SSH
 * authentication still uses OpenKeychain.
 */
class OpenKeychainCryptoClient(
  private val activity: ComponentActivity,
  private val interaction: OpenKeychainInteraction,
  private val dispatcher: DispatcherProvider,
  private val apiFactory: (Context, IOpenPgpService2) -> OpenPgpApi = ::OpenPgpApi,
) {
  suspend fun decrypt(ciphertext: ByteArray): ByteArray =
    execute(Intent(OpenPgpApi.ACTION_DECRYPT_VERIFY), ciphertext).second

  suspend fun encrypt(
    identities: List<PGPIdentifier>,
    plaintext: ByteArray,
    asciiArmor: Boolean,
  ): ByteArray {
    val ids = identities.filterIsInstance<PGPIdentifier.KeyId>().map { it.id }
    val users = identities.filterIsInstance<PGPIdentifier.UserId>().map { it.email }
    val resolved = if (users.isEmpty()) longArrayOf() else selectKeyIds(users.toTypedArray())
    val recipients = (ids + resolved.toList()).distinct().toLongArray()
    require(recipients.isNotEmpty()) { "No PGPony encryption keys selected" }
    val request =
      Intent(OpenPgpApi.ACTION_ENCRYPT)
        .putExtra(OpenPgpApi.EXTRA_KEY_IDS, recipients)
        .putExtra(OpenPgpApi.EXTRA_REQUEST_ASCII_ARMOR, asciiArmor)
    return execute(request, plaintext).second
  }

  suspend fun selectKeyIds(users: Array<String> = emptyArray()): LongArray {
    val request = Intent(OpenPgpApi.ACTION_GET_KEY_IDS).putExtra(OpenPgpApi.EXTRA_USER_IDS, users)
    val (result, bytes) = execute(request)
    bytes.wipe()
    return result.getLongArrayExtra(OpenPgpApi.RESULT_KEY_IDS)?.takeIf { it.isNotEmpty() }
      ?: error("No PGPony encryption keys selected")
  }

  private suspend fun execute(request: Intent, data: ByteArray? = null): Pair<Intent, ByteArray> {
    val context = activity.applicationContext
    val service = CompletableDeferred<IOpenPgpService2>()
    val connection =
      object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
          service.complete(IOpenPgpService2.Stub.asInterface(binder))
        }

        override fun onServiceDisconnected(name: ComponentName) {
          service.completeExceptionally(
            IllegalStateException(activity.getString(R.string.openkeychain_crypto_unavailable))
          )
        }

        override fun onNullBinding(name: ComponentName) {
          service.completeExceptionally(
            IllegalStateException(activity.getString(R.string.openkeychain_crypto_unavailable))
          )
        }
      }
    var bound = false
    try {
      val remote =
        try {
          withTimeout(10_000) {
            withContext(dispatcher.main()) {
              bound =
                context.bindService(
                  Intent(OpenPgpApi.SERVICE_INTENT_2).setPackage(PACKAGE_NAME),
                  connection,
                  Context.BIND_AUTO_CREATE,
                )
              check(bound) { activity.getString(R.string.openkeychain_crypto_unavailable) }
              service.await()
            }
          }
        } catch (error: TimeoutCancellationException) {
          throw IllegalStateException(
            activity.getString(R.string.openkeychain_crypto_timeout),
            error,
          )
        }
      val api = apiFactory(context, remote)
      var input = request
      while (true) {
        val output = ByteArrayOutputStream()
        try {
          val result =
            withContext(dispatcher.io()) { api.executeApi(input, data?.inputStream(), output) }
          when (result.getIntExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_ERROR)) {
            OpenPgpApi.RESULT_CODE_SUCCESS -> {
              if (request.action == OpenPgpApi.ACTION_DECRYPT_VERIFY) {
                val decryption =
                  IntentCompat.getParcelableExtra(
                    result,
                    OpenPgpApi.RESULT_DECRYPTION,
                    OpenPgpDecryptionResult::class.java,
                  )
                check(decryption?.result == OpenPgpDecryptionResult.RESULT_ENCRYPTED) {
                  activity.getString(R.string.openkeychain_insecure_message)
                }
              }
              return result to output.toByteArray()
            }
            OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED -> {
              val pending =
                IntentCompat.getParcelableExtra(
                  result,
                  OpenPgpApi.RESULT_INTENT,
                  PendingIntent::class.java,
                ) ?: error("PGPony returned no approval request")
              input = withContext(dispatcher.main()) { interaction.request(pending) }
            }
            else -> {
              val error =
                IntentCompat.getParcelableExtra(
                  result,
                  OpenPgpApi.RESULT_ERROR,
                  OpenPgpError::class.java,
                )
              throw IllegalStateException(error?.message ?: "PGPony operation failed")
            }
          }
        } finally {
          output.wipe()
        }
      }
    } finally {
      if (bound)
        withContext(NonCancellable + dispatcher.main()) { context.unbindService(connection) }
    }
  }

  companion object {
    const val PACKAGE_NAME = "com.pgpony.android"
  }
}
