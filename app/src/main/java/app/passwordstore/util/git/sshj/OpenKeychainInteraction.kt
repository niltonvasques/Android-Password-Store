/*
 * Copyright © 2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.util.git.sshj

import android.app.Activity
import android.app.PendingIntent
import android.content.Intent
import androidx.activity.ComponentActivity
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts.StartIntentSenderForResult
import androidx.annotation.MainThread
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import kotlinx.coroutines.CompletableDeferred
import net.schmizz.sshj.common.DisconnectReason
import net.schmizz.sshj.userauth.UserAuthException

/** Registers before the activity starts, so OpenKeychain can request approval during Git IO. */
class OpenKeychainInteraction(activity: ComponentActivity) : DefaultLifecycleObserver {
  private var pendingResult: CompletableDeferred<Intent>? = null

  val isPending: Boolean
    get() = pendingResult != null

  private val launcher =
    activity.registerForActivityResult(StartIntentSenderForResult()) { result ->
      val pending = pendingResult ?: return@registerForActivityResult
      if (result.resultCode == Activity.RESULT_OK && result.data != null) {
        pending.complete(result.data!!)
      } else {
        pending.completeExceptionally(canceled())
      }
    }

  init {
    activity.lifecycle.addObserver(this)
  }

  @MainThread
  suspend fun request(pendingIntent: PendingIntent): Intent {
    check(pendingResult == null) { "An OpenKeychain approval is already pending" }
    val result = CompletableDeferred<Intent>()
    pendingResult = result
    return try {
      launcher.launch(IntentSenderRequest.Builder(pendingIntent).build())
      result.await()
    } finally {
      if (pendingResult === result) pendingResult = null
    }
  }

  override fun onDestroy(owner: LifecycleOwner) {
    pendingResult?.completeExceptionally(canceled())
    pendingResult = null
  }

  private fun canceled() = UserAuthException(DisconnectReason.AUTH_CANCELLED_BY_USER)
}
