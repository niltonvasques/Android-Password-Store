/*
 * Copyright © 2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.ui.sshkeygen

import android.os.Bundle
import androidx.lifecycle.lifecycleScope
import app.passwordstore.ui.git.base.BaseGitActivity
import app.passwordstore.util.git.sshj.OpenKeychainKeyProvider
import app.passwordstore.util.git.sshj.setUpBouncyCastleForSshj
import com.github.michaelbull.result.fold
import com.github.michaelbull.result.runCatching
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Selects an external signing key without connecting to or modifying a Git repository. */
class OpenKeychainKeySelectionActivity : BaseGitActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    lifecycleScope.launch {
      runCatching {
          withContext(dispatcherProvider.io()) { setUpBouncyCastleForSshj() }
          OpenKeychainKeyProvider.prepareAndUse(
            this@OpenKeychainKeySelectionActivity,
            openKeychainInteraction,
            dispatcherProvider,
            selectNewKey = true,
          ) {}
          setResult(RESULT_OK)
          finish()
        }
        .fold(
          success = {},
          failure = { error -> promptOnErrorHandler(error) { finish() } },
        )
    }
  }
}
