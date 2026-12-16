package org.splify2.steerui

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

private const val PROVIDER = "AndroidKeyStore"
private fun keyStore() = KeyStore.getInstance(PROVIDER).apply { load(null) }
private fun Node.alias(metadata: Boolean) = when {
    metadata -> "SteerUI.subscription.$id"
    amnezia -> "SteerUI.amnezia.$id"
    else -> "SteerUI.xs.$id"
}

internal fun Node.vault(context: Context, create: Boolean = false, metadata: Boolean = false): ProfileStore {
    require(encrypted && (!metadata || subscription))
    val alias = alias(metadata)
    // Recovery may be necessary because the old key itself is unreadable.
    // The profile and subscription document have separate aliases.
    val existing = if (create && subscription) null else keyStore().getKey(alias, null) as? SecretKey
    val secret = if (create && existing == null) {
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
            generateKey()
        }
    } else {
        check(!create)
        checkNotNull(existing)
    }
    return when {
        metadata -> ProfileStore.subscription(context.noBackupFilesDir, id, secret)
        amnezia -> ProfileStore.amnezia(context.noBackupFilesDir, id, secret)
        else -> ProfileStore(context.noBackupFilesDir, id, secret)
    }
}

internal fun Node.readSubscription(context: Context) =
    vault(context, metadata = true).read().secret(SubscriptionDocument::decode)

internal fun subscriptionProfileIntact(
    describe: (ByteArray) -> XProfile = ::describeProfile, read: () -> ByteArray
): Boolean = try {
    val profile = read().secret(describe)
    profile.version == 2 && (profile.usable || profile.pending)
} catch (_: Exception) {
    false
}

internal fun Node.eraseProfile(context: Context) {
    require(encrypted)
    try { vault(context).delete() } finally { keyStore().deleteEntry(alias(false)) }
}

internal fun Node.erase(context: Context) {
    try { eraseProfile(context) } finally {
        if (subscription) {
            try { vault(context, metadata = true).delete() } finally { keyStore().deleteEntry(alias(true)) }
        }
    }
}

internal inline fun <T> ByteArray.secret(block: (ByteArray) -> T): T =
    try { block(this) } finally { fill(0) }

internal inline fun <T> Node.withEndpoint(context: Context, block: (ByteArray) -> T): T {
    require(!packet)
    return (if (amnezia) vault(context).read() else link.toByteArray()).secret(block)
}

internal data class XNode(val name: String, val label: String, val country: String, val kbps: Long,
                          val rtt: Long, val modes: Int, val load: Int, val selected: Boolean) {
    fun supports(mode: String) = when (mode) {
        "tcp" -> modes and 1 != 0
        "quic" -> modes and 2 != 0
        else -> true
    }
}

internal data class XProfile(
    val version: Int = 0, val address: String = "", val mtu: Int = 1280, val until: Long = 0,
    val full: Boolean = true, val nodes: List<XNode> = emptyList(),
    val revoked: Boolean = false, val invalid: Boolean = false
) {
    val pending get() = version == 2 && until == 0L
    val expired get() = until != 0L && until <= System.currentTimeMillis() / 1000
    val usable get() = !pending && !revoked && !invalid && !expired && version != 0
    fun supports(node: Node) = if (nodes.isEmpty()) node.xsChoice.isEmpty() else nodes.any {
        it.supports(node.xsTransport) && (node.xsChoice.isEmpty() || node.xsChoice == it.country || node.xsChoice == it.name)
    }
}

internal fun describeProfile(profile: ByteArray): XProfile {
    if (profile.isEmpty()) return XProfile(revoked = true)
    val fields = requireNotNull(Core.xsInfo(profile))
    val address = (3 downTo 0).joinToString(".") { ((fields[0] shr (it * 8)) and 255L).toString() }
    val nodes = if (fields[5] == 0L) emptyList() else requireNotNull(Core.xsNodes(profile)).map {
        val v = it.decodeToString().split('\t')
        XNode(v[0], v[1], v[2], v[3].toLong(), v[4].toLong(), v[5].toInt(), v[6].toInt(), v[7] == "1")
    }
    return XProfile(fields[2].toInt(), address, fields[1].toInt(), fields[3], fields[4] != 0L, nodes)
}

internal fun String.choiceBytes() = takeIf { it.isNotEmpty() }?.toByteArray()

internal fun Node.configure(profile: ByteArray, choice: String = xsChoice): ByteArray =
    requireNotNull(Core.xsConfigure(profile, xsTransport.toByteArray(), choice.choiceBytes()))
