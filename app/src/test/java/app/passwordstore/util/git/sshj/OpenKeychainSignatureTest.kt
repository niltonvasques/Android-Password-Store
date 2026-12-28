/*
 * Copyright © 2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
package app.passwordstore.util.git.sshj

import com.hierynomus.sshj.key.KeyAlgorithm
import com.hierynomus.sshj.key.KeyAlgorithms
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.ECKey
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import net.schmizz.sshj.common.Buffer.PlainBuffer
import net.schmizz.sshj.common.Factory
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.openintents.ssh.authentication.SshAuthenticationApi

class OpenKeychainSignatureTest {
  private val challenge = "SSH authentication challenge".toByteArray()

  @Test
  fun rsaSha256() = checkSignature(KeyAlgorithms.RSASHA256(), rsa(), SshAuthenticationApi.SHA256)

  @Test
  fun rsaSha512() = checkSignature(KeyAlgorithms.RSASHA512(), rsa(), SshAuthenticationApi.SHA512)

  @Test
  fun ecdsa() =
    checkSignature(
      KeyAlgorithms.ECDSASHANistp256(),
      KeyPairGenerator.getInstance("EC", BouncyCastleProvider())
        .apply {
          initialize(ECGenParameterSpec("secp256r1"))
        }
        .generateKeyPair(),
      SshAuthenticationApi.SHA512,
    )

  @Test
  fun ed25519() =
    checkSignature(
      KeyAlgorithms.EdDSA25519(),
      KeyPairGenerator.getInstance("EdDSA", BouncyCastleProvider())
        .apply {
          initialize(ECGenParameterSpec("ed25519"))
        }
        .generateKeyPair(),
      SshAuthenticationApi.SHA512,
    )

  @Test
  fun ordinaryPrivateKeyStillWorks() {
    setUpBouncyCastleForSshj()
    val keys = rsa()
    val factory = KeyAlgorithms.RSASHA256()
    val signer = OpenKeychainWrappedKeyAlgorithmFactory(factory).create().newSignature()
    signer.initSign(keys.private)
    signer.update(challenge)
    val wireSignature =
      PlainBuffer().putString(factory.name).putBytes(signer.encode(signer.sign())).compactData
    val verifier = factory.create().newSignature()
    verifier.initVerify(keys.public)
    verifier.update(challenge)
    assertTrue(verifier.verify(wireSignature))
  }

  private fun checkSignature(
    factory: Factory.Named<KeyAlgorithm>,
    keys: KeyPair,
    expectedHash: Int,
  ) {
    setUpBouncyCastleForSshj()
    val remoteKey =
      object : OpenKeychainPrivateKey {
        override fun getAlgorithm(): String = keys.private.algorithm

        override fun getParams() = (keys.private as? ECKey)?.params

        override suspend fun sign(challenge: ByteArray, hashAlgorithm: Int): ByteArray {
          assertContentEquals(this@OpenKeychainSignatureTest.challenge, challenge)
          assertEquals(expectedHash, hashAlgorithm)
          val remoteSigner = factory.create().newSignature()
          remoteSigner.initSign(keys.private)
          remoteSigner.update(challenge)
          return PlainBuffer()
            .putString(factory.name)
            .putBytes(remoteSigner.encode(remoteSigner.sign()))
            .compactData
        }
      }
    assertNull(remoteKey.encoded)
    val signer = OpenKeychainWrappedKeyAlgorithmFactory(factory).create().newSignature()
    // Exercise both update overloads, as SSHJ can stream the signed challenge in pieces.
    signer.initSign(remoteKey)
    signer.update(challenge.copyOfRange(0, 3))
    signer.update(challenge, 3, challenge.size - 3)
    val signature =
      PlainBuffer().putString(factory.name).putBytes(signer.encode(signer.sign())).compactData
    val verifier = factory.create().newSignature()
    verifier.initVerify(keys.public)
    verifier.update(challenge)
    assertTrue(verifier.verify(signature))
  }

  private fun rsa(): KeyPair =
    KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
}
