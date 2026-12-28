/*
 * Copyright © 2026 The Android Password Store Authors. All Rights Reserved.
 * SPDX-License-Identifier: GPL-3.0-only
 */
plugins {
  id("com.github.android-password-store.android-library")
}

android {
  namespace = "org.openintents.ssh.authentication"
  buildFeatures { aidl = true }
  defaultConfig { consumerProguardFiles("consumer-rules.pro") }
}
