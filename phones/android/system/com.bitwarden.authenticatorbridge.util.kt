package com.bitwarden.authenticatorbridge.util

import javax.crypto.spec.SecretKeySpec

fun generateSecretKey() = Result.success(SecretKeySpec(ByteArray(32), "AES"))
