/*
 * Copyright © 2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.util.settings

import com.github.ivanshafran.sharedpreferencesmock.SPMockBuilder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import org.junit.Rule
import org.junit.rules.TemporaryFolder

class OpenKeychainGitSettingsTest {
  @get:Rule val temporaryFolder = TemporaryFolder()

  private fun settings() =
    GitSettings(
      SPMockBuilder().createSharedPreferences(),
      SPMockBuilder().createSharedPreferences(),
      temporaryFolder.root.path,
    )

  @Test
  fun acceptsOpenKeychainForSsh() {
    val settings = settings()
    assertIs<GitSettings.UpdateConnectionSettingsResult.Valid>(
      settings.updateConnectionSettingsIfValid(
        AuthMode.SshKey,
        AuthMode.OpenKeychain,
        "git@example.com:passwords.git",
      )
    )
    assertEquals(AuthMode.OpenKeychain, settings.authMode)
  }

  @Test
  fun rejectsOpenKeychainForHttps() {
    assertIs<GitSettings.UpdateConnectionSettingsResult.AuthModeMismatch>(
      settings()
        .updateConnectionSettingsIfValid(
          AuthMode.SshKey,
          AuthMode.OpenKeychain,
          "https://git@example.com/passwords.git",
        )
    )
  }

  @Test
  fun requiresSshUsername() {
    assertIs<GitSettings.UpdateConnectionSettingsResult.MissingUsername>(
      settings()
        .updateConnectionSettingsIfValid(
          AuthMode.SshKey,
          AuthMode.OpenKeychain,
          "ssh://example.com/passwords.git",
        )
    )
  }

  @Test
  fun recognizesLegacyOpenKeychainPreference() {
    assertEquals(AuthMode.OpenKeychain, AuthMode.fromString("OpenKeychain"))
  }
}
