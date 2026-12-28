/*
 * Copyright © 2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.ui.pgp

import android.content.Intent
import android.os.Bundle
import androidx.lifecycle.lifecycleScope
import app.passwordstore.crypto.PGPIdentifier
import app.passwordstore.ui.crypto.BasePGPActivity
import kotlinx.coroutines.launch

class OpenKeychainEncryptionKeySelectionActivity : BasePGPActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    lifecycleScope.launch {
      val keys = withOpenKeychain { it.selectKeyIds() }
      val result =
        Intent()
          .putExtra(
            PGPKeyListActivity.EXTRA_SELECTED_KEY,
            keys.joinToString("\n") { PGPIdentifier.KeyId(it).toString() },
          )
      setResult(RESULT_OK, result)
      finish()
    }
  }
}
