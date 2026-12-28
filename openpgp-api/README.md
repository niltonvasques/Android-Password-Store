# OpenPGP API

The OpenPGP Binder API, data classes and stream helpers are copied unchanged from
https://github.com/open-keychain/openpgp-api at commit `8bc98b412bd7cd546b33eac1ced1c1cb302906ca`
(`openpgp-api/src/main/`). Unused preference widgets and resources are omitted.
The upstream Apache-2.0 license is included in `LICENSE`.

The manifest and Gradle configuration are adapted to this project. Parcelable class names
are preserved across release optimization because they form part of the IPC protocol.
