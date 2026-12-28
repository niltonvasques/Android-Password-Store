/*
 * Copyright © 2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.util.crypto

import android.app.Activity
import android.app.Application
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Intent
import android.os.ParcelFileDescriptor
import androidx.activity.ComponentActivity
import app.passwordstore.crypto.PGPIdentifier
import app.passwordstore.util.coroutines.DispatcherProvider
import app.passwordstore.util.git.sshj.OpenKeychainInteraction
import java.io.InputStream
import java.io.OutputStream
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import net.schmizz.sshj.common.DisconnectReason
import net.schmizz.sshj.userauth.UserAuthException
import org.junit.runner.RunWith
import org.openintents.openpgp.IOpenPgpService2
import org.openintents.openpgp.OpenPgpDecryptionResult
import org.openintents.openpgp.util.OpenPgpApi
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowApplication

@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [35])
class OpenKeychainCryptoClientTest {
  private lateinit var controller: ActivityController<ComponentActivity>
  private lateinit var activity: ComponentActivity
  private lateinit var application: ShadowApplication
  private lateinit var client: OpenKeychainCryptoClient
  private lateinit var operation: (Intent, ByteArray) -> Pair<Intent, ByteArray>
  private val ciphertext = "test ciphertext".toByteArray()
  private val plaintext = "test password\nusername: test".toByteArray()

  @BeforeTest
  fun setup() {
    controller = Robolectric.buildActivity(ComponentActivity::class.java)
    activity = controller.get()
    val interaction = OpenKeychainInteraction(activity)
    controller.setup()
    application = shadowOf(activity.application)
    application.setBindServiceCallsOnServiceConnectedDirectly(true)
    client =
      OpenKeychainCryptoClient(
        activity,
        interaction,
        object : DispatcherProvider {
          override fun main() = Dispatchers.Unconfined

          override fun io() = Dispatchers.Unconfined
        },
        // Robolectric's file-backed pipes do not block on an empty read. Exercise the app's
        // stream/retry logic directly while retaining real service binding and activity results.
        apiFactory = { context, service ->
          object : OpenPgpApi(context, service) {
            override fun executeApi(
              request: Intent,
              input: InputStream?,
              output: OutputStream?,
            ): Intent {
              val bytes = input?.use { it.readBytes() } ?: byteArrayOf()
              val (result, data) = operation(request, bytes)
              output?.use { it.write(data) }
              return result
            }
          }
        },
      )
  }

  @AfterTest
  fun cleanup() {
    controller.pause().stop().destroy()
  }

  @Test
  fun decryptsThroughExternalServiceWithoutSendingPassphrase() = runBlocking {
    bind { request, input ->
      assertEquals(OpenPgpApi.ACTION_DECRYPT_VERIFY, request.action)
      assertContentEquals(ciphertext, input)
      assertFalse(request.hasExtra(OpenPgpApi.EXTRA_PASSPHRASE))
      encryptedResult() to plaintext
    }
    assertContentEquals(plaintext, client.decrypt(ciphertext))
    assertEquals(1, application.unboundServiceConnections.size)
  }

  @Test
  fun refusesInsecureSignedOnlyAndMissingEncryptionMetadata() = runBlocking {
    for (status in
      listOf(
        OpenPgpDecryptionResult.RESULT_INSECURE,
        OpenPgpDecryptionResult.RESULT_NOT_ENCRYPTED,
        null,
      )) {
      bind { _, _ ->
        val result = success()
        if (status != null)
          result.putExtra(OpenPgpApi.RESULT_DECRYPTION, OpenPgpDecryptionResult(status))
        result to plaintext
      }
      val error = runCatching { client.decrypt(ciphertext) }.exceptionOrNull()
      assertIs<IllegalStateException>(error)
      assertTrue(error.message!!.contains("not securely encrypted"))
    }
    assertEquals(3, application.unboundServiceConnections.size)
  }

  @Test
  fun approvalRetriesOriginalCiphertextAndDiscardsPartialOutput() = runBlocking {
    var attempts = 0
    val approval = approval()
    bind { request, input ->
      assertContentEquals(ciphertext, input)
      attempts++
      if (!request.getBooleanExtra("approved", false))
        pending(approval) to "discard me".toByteArray()
      else encryptedResult() to plaintext
    }
    val operation = async(start = CoroutineStart.UNDISPATCHED) { client.decrypt(ciphertext) }
    val request = shadowOf(activity).lastIntentSenderRequest
    activity.activityResultRegistry.dispatchResult(
      request.requestCode,
      Activity.RESULT_OK,
      Intent(OpenPgpApi.ACTION_DECRYPT_VERIFY).putExtra("approved", true),
    )
    assertContentEquals(plaintext, withTimeout(1000) { operation.await() })
    assertEquals(2, attempts)
    assertEquals(1, application.unboundServiceConnections.size)
  }

  @Test
  fun canceledApprovalDoesNotReturnPlaintext() = runBlocking {
    val approval = approval()
    bind { _, _ -> pending(approval) to plaintext }
    val operation =
      async(start = CoroutineStart.UNDISPATCHED) { runCatching { client.decrypt(ciphertext) } }
    val request = shadowOf(activity).lastIntentSenderRequest
    activity.activityResultRegistry.dispatchResult(
      request.requestCode,
      Activity.RESULT_CANCELED,
      null,
    )
    val error = withTimeout(1000) { operation.await() }.exceptionOrNull()
    assertIs<UserAuthException>(error)
    assertEquals(DisconnectReason.AUTH_CANCELLED_BY_USER, error.disconnectReason)
    assertEquals(1, application.unboundServiceConnections.size)
  }

  @Test
  fun encryptsForKeyIdsAndResolvedUserIds() = runBlocking {
    bind { request, input ->
      when (request.action) {
        OpenPgpApi.ACTION_GET_KEY_IDS -> {
          assertContentEquals(
            arrayOf("test@example.com"),
            request.getStringArrayExtra(OpenPgpApi.EXTRA_USER_IDS),
          )
          success().putExtra(OpenPgpApi.RESULT_KEY_IDS, longArrayOf(2L)) to byteArrayOf()
        }
        OpenPgpApi.ACTION_ENCRYPT -> {
          assertContentEquals(
            longArrayOf(1L, 2L),
            request.getLongArrayExtra(OpenPgpApi.EXTRA_KEY_IDS),
          )
          assertTrue(request.getBooleanExtra(OpenPgpApi.EXTRA_REQUEST_ASCII_ARMOR, false))
          assertContentEquals(plaintext, input)
          success() to ciphertext
        }
        else -> error("Unexpected request")
      }
    }
    assertContentEquals(
      ciphertext,
      client.encrypt(
        listOf(PGPIdentifier.KeyId(1L), PGPIdentifier.UserId("test@example.com")),
        plaintext,
        true,
      ),
    )
    assertEquals(2, application.unboundServiceConnections.size)
  }

  @Test
  fun missingProviderFailsWithoutHanging() = runBlocking {
    application.declareActionUnbindable(OpenPgpApi.SERVICE_INTENT_2)
    val error = runCatching { withTimeout(1000) { client.decrypt(ciphertext) } }.exceptionOrNull()
    assertIs<IllegalStateException>(error)
    assertTrue(error.message!!.contains("same Android profile"))
  }

  private fun bind(operation: (Intent, ByteArray) -> Pair<Intent, ByteArray>) {
    this.operation = operation
    val service =
      object : IOpenPgpService2.Stub() {
        override fun createOutputPipe(id: Int): ParcelFileDescriptor {
          error("Replaced by the test API executor")
        }

        override fun execute(request: Intent, input: ParcelFileDescriptor?, id: Int): Intent {
          error("Replaced by the test API executor")
        }
      }
    application.setComponentNameAndServiceForBindService(
      ComponentName("org.sufficientlysecure.keychain", ".remote.OpenPgpService2"),
      service,
    )
  }

  private fun approval() =
    PendingIntent.getActivity(
      activity,
      0,
      Intent("test.approve").setPackage(activity.packageName),
      PendingIntent.FLAG_IMMUTABLE,
    )

  private fun pending(approval: PendingIntent) =
    Intent()
      .putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED)
      .putExtra(OpenPgpApi.RESULT_INTENT, approval)

  private fun success() = Intent().putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_SUCCESS)

  private fun encryptedResult() =
    success()
      .putExtra(
        OpenPgpApi.RESULT_DECRYPTION,
        OpenPgpDecryptionResult(OpenPgpDecryptionResult.RESULT_ENCRYPTED),
      )
}
