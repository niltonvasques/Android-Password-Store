/*
 * Copyright © 2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.util.git.sshj

import android.app.Activity
import android.app.Application
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Intent
import androidx.appcompat.app.AppCompatActivity
import app.passwordstore.util.coroutines.DispatcherProvider
import app.passwordstore.util.extensions.sharedPrefs
import app.passwordstore.util.settings.PreferenceKeys
import java.security.KeyPairGenerator
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import net.schmizz.sshj.common.DisconnectReason
import net.schmizz.sshj.userauth.UserAuthException
import org.junit.runner.RunWith
import org.openintents.ssh.authentication.ISshAuthenticationService
import org.openintents.ssh.authentication.SshAuthenticationApi
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowApplication

@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [35])
class OpenKeychainKeyProviderTest {
  private lateinit var controller: ActivityController<AppCompatActivity>
  private lateinit var activity: AppCompatActivity
  private lateinit var interaction: OpenKeychainInteraction
  private lateinit var application: ShadowApplication
  private var destroyed = false
  private val dispatcher =
    object : DispatcherProvider {
      override fun main() = Dispatchers.Unconfined

      override fun io() = Dispatchers.Unconfined
    }

  @BeforeTest
  fun setup() {
    controller = Robolectric.buildActivity(AppCompatActivity::class.java)
    activity = controller.get()
    activity.setTheme(androidx.appcompat.R.style.Theme_AppCompat)
    interaction = OpenKeychainInteraction(activity)
    controller.setup()
    application = shadowOf(activity.application)
    application.setBindServiceCallsOnServiceConnectedDirectly(true)
  }

  @AfterTest
  fun cleanup() {
    if (!destroyed) controller.pause().stop().destroy()
  }

  @Test
  fun absentServiceFailsWithoutWaitingForCallback() = runBlocking {
    application.declareActionUnbindable(SshAuthenticationApi.SERVICE_INTENT)
    val error = runCatching {
      withTimeout(1000) {
        OpenKeychainKeyProvider.prepareAndUse(activity, interaction, dispatcher) {
          error("An absent service must not supply a key")
        }
      }
    }
      .exceptionOrNull()
    assertIs<UserAuthException>(error)
    assertTrue(error.message!!.contains("same Android profile"))
  }

  @Test
  fun storesOnlyKeyIdentifierAndUnbindsOnFailure() = runBlocking {
    setUpBouncyCastleForSshj()
    val publicKey =
      KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public
    bindService { request ->
      success().apply {
        when (request.action) {
          SshAuthenticationApi.ACTION_SELECT_KEY ->
            putExtra(SshAuthenticationApi.EXTRA_KEY_ID, "test-key")
          SshAuthenticationApi.ACTION_GET_SSH_PUBLIC_KEY ->
            putExtra(SshAuthenticationApi.EXTRA_SSH_PUBLIC_KEY, toSshPublicKey(publicKey))
          else -> error("Unexpected request: ${request.action}")
        }
      }
    }
    val failure = IllegalStateException("SSH authentication failed")
    val error = runCatching {
      OpenKeychainKeyProvider.prepareAndUse(activity, interaction, dispatcher) { provider ->
        assertEquals(publicKey, provider.public)
        assertNull(provider.private.encoded)
        throw failure
      }
    }
      .exceptionOrNull()
    assertEquals(failure, error)
    assertEquals(
      "test-key",
      activity.sharedPrefs.getString(PreferenceKeys.SSH_OPENKEYSTORE_KEYID, null),
    )
    assertEquals(1, application.unboundServiceConnections.size)
  }

  @Test
  fun rejectedApprovalCancelsAndUnbinds() = runBlocking {
    approvalRequired()
    val operation =
      async(start = CoroutineStart.UNDISPATCHED) {
        runCatching { OpenKeychainKeyProvider.prepareAndUse(activity, interaction, dispatcher) {} }
      }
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
  fun destroyedActivityCancelsApprovalAndUnbinds() = runBlocking {
    approvalRequired()
    val operation =
      async(start = CoroutineStart.UNDISPATCHED) {
        runCatching { OpenKeychainKeyProvider.prepareAndUse(activity, interaction, dispatcher) {} }
      }
    controller.pause().stop().destroy()
    destroyed = true
    val error = withTimeout(1000) { operation.await() }.exceptionOrNull()
    assertIs<UserAuthException>(error)
    assertEquals(DisconnectReason.AUTH_CANCELLED_BY_USER, error.disconnectReason)
    assertEquals(1, application.unboundServiceConnections.size)
  }

  private fun approvalRequired() {
    val approval =
      PendingIntent.getActivity(
        activity,
        0,
        Intent("test.openkeychain.approve").setPackage(activity.packageName),
        PendingIntent.FLAG_IMMUTABLE,
      )
    bindService {
      Intent()
        .putExtra(
          SshAuthenticationApi.EXTRA_RESULT_CODE,
          SshAuthenticationApi.RESULT_CODE_USER_INTERACTION_REQUIRED,
        )
        .putExtra(SshAuthenticationApi.EXTRA_PENDING_INTENT, approval)
    }
  }

  private fun bindService(execute: (Intent) -> Intent) {
    val service =
      object : ISshAuthenticationService.Stub() {
        override fun execute(intent: Intent): Intent = execute.invoke(intent)
      }
    application.setComponentNameAndServiceForBindService(
      ComponentName(OpenKeychainKeyProvider.PACKAGE_NAME, "SshAuthenticationService"),
      service,
    )
  }

  private fun success() =
    Intent()
      .putExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, SshAuthenticationApi.RESULT_CODE_SUCCESS)
}
