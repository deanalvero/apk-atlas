package io.github.deanalvero.apkatlas

import java.security.MessageDigest

internal actual suspend fun certificateDigest(bytes: ByteArray): ByteArray? =
    MessageDigest.getInstance("SHA-256").digest(bytes)
