/*
 * Copyright © 2014-2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */

package app.passwordstore.crypto

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PGPIdentifierTest {

  @Test
  fun parseHexKeyIdWithout0xPrefix() {
    val identifier = PGPIdentifier.fromString("79E8208280490C77")
    assertNotNull(identifier)
    assertTrue { identifier is PGPIdentifier.KeyId }
  }

  @Test
  fun parseHexKeyId() {
    val identifier = PGPIdentifier.fromString("0x79E8208280490C77")
    assertNotNull(identifier)
    assertTrue { identifier is PGPIdentifier.KeyId }
  }

  @Test
  fun parseV4FingerprintTakesLastOctets() {
    assertEquals(
      PGPIdentifier.fromString("0009CB5724D50AE6"),
      PGPIdentifier.fromString("687FD43B93BECB6291134A7D0009CB5724D50AE6"),
    )
  }

  @Test
  fun parseV5FingerprintTakesFirstOctets() {
    val fingerprint = "B167FDD57885951F8A17286E900D1BADBF361A97891DD393824EAC1676B14BAB"
    val expected = PGPIdentifier.fromString("B167FDD57885951F")
    assertTrue { expected is PGPIdentifier.KeyId }
    assertEquals(expected, PGPIdentifier.fromString(fingerprint))
    assertEquals(expected, PGPIdentifier.fromString("0x$fingerprint"))
  }

  @Test
  fun parseValidEmail() {
    val identifier = PGPIdentifier.fromString("john.doe@example.org")
    assertNotNull(identifier)
    assertTrue { identifier is PGPIdentifier.UserId }
  }

  @Test
  fun parseEmailWithoutTLD() {
    val identifier = PGPIdentifier.fromString("john.doe@example")
    assertNotNull(identifier)
    assertTrue { identifier is PGPIdentifier.UserId }
  }
}
