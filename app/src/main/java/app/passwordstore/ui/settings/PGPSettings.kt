/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.ui.settings

import android.content.Intent
import android.widget.Toast
import androidx.fragment.app.FragmentActivity
import app.passwordstore.R
import app.passwordstore.ui.pgp.PGPKeyListActivity
import app.passwordstore.util.crypto.OpenKeychainCryptoClient
import app.passwordstore.util.extensions.sharedPrefs
import app.passwordstore.util.settings.PreferenceKeys
import de.Maxr1998.modernpreferences.PreferenceScreen
import de.Maxr1998.modernpreferences.helpers.onClick
import de.Maxr1998.modernpreferences.helpers.pref
import de.Maxr1998.modernpreferences.helpers.switch

class PGPSettings(private val activity: FragmentActivity) : SettingsProvider {

  override fun provideSettings(builder: PreferenceScreen.Builder) {
    builder.apply {
      switch(PreferenceKeys.USE_OPENKEYCHAIN) {
        titleRes = R.string.openkeychain_passwords_title
        summaryRes = R.string.openkeychain_passwords_summary
        defaultValue = false
      }
      pref("_") {
        titleRes = R.string.pref_pgp_key_manager_title
        persistent = false
        onClick {
          if (activity.sharedPrefs.getBoolean(PreferenceKeys.USE_OPENKEYCHAIN, false)) {
            val intent =
              activity.packageManager.getLaunchIntentForPackage(
                OpenKeychainCryptoClient.PACKAGE_NAME
              )
            if (intent != null) activity.startActivity(intent)
            else
              Toast.makeText(activity, R.string.openkeychain_crypto_unavailable, Toast.LENGTH_LONG)
                .show()
          } else
            (activity as SettingsActivity)
              .repositorySettings
              .sshKeyAction
              .launch(Intent(activity, PGPKeyListActivity::class.java))
          false
        }
      }
      switch(PreferenceKeys.ASCII_ARMOR) {
        titleRes = R.string.pref_pgp_ascii_armor_title
        persistent = true
      }
    }
  }
}
