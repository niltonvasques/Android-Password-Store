/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.util.git.sshj

import android.app.PendingIntent
import android.content.Intent
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.IntentCompat
import androidx.core.content.edit
import app.passwordstore.R
import app.passwordstore.util.coroutines.DispatcherProvider
import app.passwordstore.util.extensions.sharedPrefs
import app.passwordstore.util.settings.PreferenceKeys
import java.security.PublicKey
import java.security.interfaces.ECKey
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import net.schmizz.sshj.common.KeyType
import net.schmizz.sshj.userauth.UserAuthException
import net.schmizz.sshj.userauth.keyprovider.KeyProvider
import org.openintents.ssh.authentication.ISshAuthenticationService
import org.openintents.ssh.authentication.SshAuthenticationApi
import org.openintents.ssh.authentication.SshAuthenticationApiError
import org.openintents.ssh.authentication.SshAuthenticationConnection
import org.openintents.ssh.authentication.request.KeySelectionRequest
import org.openintents.ssh.authentication.request.Request
import org.openintents.ssh.authentication.request.SigningRequest
import org.openintents.ssh.authentication.request.SshPublicKeyRequest
import org.openintents.ssh.authentication.response.KeySelectionResponse
import org.openintents.ssh.authentication.response.SigningResponse
import org.openintents.ssh.authentication.response.SshPublicKeyResponse

/** Holds only a public key and a signing handle; the private key stays in OpenKeychain. */
class OpenKeychainKeyProvider
private constructor(
  private val activity: AppCompatActivity,
  private val interaction: OpenKeychainInteraction,
  private val dispatcherProvider: DispatcherProvider,
) : KeyProvider {
  private val connection = SshAuthenticationConnection(activity.applicationContext, PACKAGE_NAME)
  private var bound = false
  private lateinit var api: SshAuthenticationApi
  private lateinit var publicKey: PublicKey
  private lateinit var privateKey: OpenKeychainPrivateKey

  private var keyId: String?
    get() = activity.sharedPrefs.getString(PreferenceKeys.SSH_OPENKEYSTORE_KEYID, null)
    set(value) {
      activity.sharedPrefs.edit { putString(PreferenceKeys.SSH_OPENKEYSTORE_KEYID, value) }
    }

  private suspend fun prepare(selectNewKey: Boolean) {
    try {
      withTimeout(10_000) {
        withContext(dispatcherProvider.main()) {
          val service = CompletableDeferred<ISshAuthenticationService>()
          bound =
            connection.connect(
              object : SshAuthenticationConnection.OnBound {
                override fun onBound(sshAgent: ISshAuthenticationService) {
                  service.complete(sshAgent)
                }

                override fun onError() {
                  service.completeExceptionally(unavailable())
                }
              }
            )
          if (!bound) throw unavailable()
          api = SshAuthenticationApi(activity.applicationContext, service.await())
        }
      }
    } catch (_: TimeoutCancellationException) {
      throw UserAuthException(activity.getString(R.string.openkeychain_timeout))
    }

    if (selectNewKey || keyId == null) selectKey()
    fetchPublicKey()
    val selectedKey = requireNotNull(keyId)
    privateKey =
      object : OpenKeychainPrivateKey {
        override suspend fun sign(challenge: ByteArray, hashAlgorithm: Int): ByteArray {
          val result = execute(SigningRequest(challenge, selectedKey, hashAlgorithm))
          return requireNotNull(SigningResponse(result).signature) {
            "OpenKeychain returned no SSH signature"
          }
        }

        override fun getAlgorithm(): String = publicKey.algorithm

        override fun getParams() = (publicKey as? ECKey)?.params
      }
  }

  private suspend fun selectKey() {
    val selected = KeySelectionResponse(execute(KeySelectionRequest())).keyId
    require(!selected.isNullOrBlank()) { "OpenKeychain returned no authentication key" }
    keyId = selected
  }

  private suspend fun fetchPublicKey(retry: Boolean = true) {
    val result =
      try {
        execute(SshPublicKeyRequest(requireNotNull(keyId)))
      } catch (error: MissingKeyException) {
        if (!retry) throw error
        keyId = null
        selectKey()
        fetchPublicKey(retry = false)
        return
      }
    publicKey =
      SshPublicKeyResponse(result).sshPublicKey?.let(::parseSshPublicKey)
        ?: throw UserAuthException("OpenKeychain returned an invalid SSH public key")
  }

  private suspend fun execute(request: Request): Intent {
    var input = request.toIntent()
    while (true) {
      val result = withContext(dispatcherProvider.io()) { api.executeApi(input) }
      when (
        result.getIntExtra(
          SshAuthenticationApi.EXTRA_RESULT_CODE,
          SshAuthenticationApi.RESULT_CODE_ERROR,
        )
      ) {
        SshAuthenticationApi.RESULT_CODE_SUCCESS -> return result
        SshAuthenticationApi.RESULT_CODE_USER_INTERACTION_REQUIRED -> {
          val pending =
            IntentCompat.getParcelableExtra(
              result,
              SshAuthenticationApi.EXTRA_PENDING_INTENT,
              PendingIntent::class.java,
            ) ?: throw UserAuthException("OpenKeychain returned no approval request")
          input = withContext(dispatcherProvider.main()) { interaction.request(pending) }
        }
        else -> {
          val error =
            IntentCompat.getParcelableExtra(
              result,
              SshAuthenticationApi.EXTRA_ERROR,
              SshAuthenticationApiError::class.java,
            )
          if (
            error?.error in
              listOf(SshAuthenticationApiError.NO_AUTH_KEY, SshAuthenticationApiError.NO_SUCH_KEY)
          ) {
            throw MissingKeyException()
          }
          throw UserAuthException(error?.message ?: "OpenKeychain SSH authentication failed")
        }
      }
    }
  }

  private fun unavailable() =
    UserAuthException(activity.getString(R.string.openkeychain_unavailable))

  override fun getPrivate() = privateKey

  override fun getPublic() = publicKey

  override fun getType(): KeyType = KeyType.fromKey(publicKey)

  private class MissingKeyException :
    UserAuthException("OpenKeychain authentication key is unavailable")

  companion object {
    const val PACKAGE_NAME = "org.sufficientlysecure.keychain"

    suspend fun prepareAndUse(
      activity: AppCompatActivity,
      interaction: OpenKeychainInteraction,
      dispatcherProvider: DispatcherProvider,
      selectNewKey: Boolean = false,
      block: (KeyProvider) -> Unit,
    ) {
      val provider = OpenKeychainKeyProvider(activity, interaction, dispatcherProvider)
      try {
        provider.prepare(selectNewKey)
        block(provider)
      } finally {
        withContext(NonCancellable + dispatcherProvider.main()) {
          if (provider.bound) {
            provider.connection.disconnect()
            provider.bound = false
          }
        }
      }
    }
  }
}
