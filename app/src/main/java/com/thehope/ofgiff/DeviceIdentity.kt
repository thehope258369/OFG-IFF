
package com.thehope.ofgiff

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement

/**
 * OFG-IFF device identity.
 *
 * The private key is generated and retained by Android Keystore.
 * Only the public key is exported.
 */
class DeviceIdentity(
    private val alias: String = DEFAULT_ALIAS
) {

    companion object {
        private const val DEFAULT_ALIAS = "ofg_iff_device_ecdh_v1"
        private const val PUBLIC_KEY_PREFIX = "OFG-DEVICE-1:"
        private const val MAX_PUBLIC_KEY_BYTES = 512
        private const val MIN_PUBLIC_KEY_BYTES = 80

        private fun openKeyStore(): KeyStore {
            return KeyStore.getInstance("AndroidKeyStore").apply {
                load(null)
            }
        }

        /**
         * Decode and validate an exported device public key.
         */
        fun decodePublicKey(text: String): PublicKey {
            require(text.startsWith(PUBLIC_KEY_PREFIX)) {
                "不是有效的 OFG-IFF 设备公钥文件"
            }

            val encoded = try {
                Base64.decode(
                    text.removePrefix(PUBLIC_KEY_PREFIX).trim(),
                    Base64.DEFAULT
                )
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("公钥编码无效", e)
            }

            require(
                encoded.size in MIN_PUBLIC_KEY_BYTES..MAX_PUBLIC_KEY_BYTES
            ) {
                "公钥长度不符合要求"
            }

            val publicKey = KeyFactory.getInstance("EC")
                .generatePublic(X509EncodedKeySpec(encoded))

            val ecKey = publicKey as? java.security.interfaces.ECPublicKey
                ?: throw IllegalArgumentException("公钥不是 EC 类型")

            require(ecKey.params.curve.field.fieldSize == 256) {
                "只支持 P-256 设备公钥"
            }

            return publicKey
        }

        /**
         * SHA-256 fingerprint of the public key's X.509 encoding.
         */
        fun fingerprint(publicKey: PublicKey): String {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(publicKey.encoded)

            return digest.joinToString("") {
                "%02X".format(it)
            }
        }
    }

    /**
     * Return the existing device key pair or create a new one.
     */
    fun getOrCreateKeyPair(): KeyPair {
        val keyStore = openKeyStore()

        if (keyStore.containsAlias(alias)) {
            val certificate = keyStore.getCertificate(alias)
                ?: throw IllegalStateException("设备公钥证书不存在")

            val privateKey = keyStore.getKey(alias, null) as? PrivateKey
                ?: throw IllegalStateException("设备私钥无法读取")

            return KeyPair(certificate.publicKey, privateKey)
        }

        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            "AndroidKeyStore"
        )

        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_AGREE_KEY
        )
            .setAlgorithmParameterSpec(
                ECGenParameterSpec("secp256r1")
            )
            .setUserAuthenticationRequired(false)
            .build()

        generator.initialize(spec)

        return generator.generateKeyPair()
    }

    /**
     * Export the device public key.
     * This string contains no private key material.
     */
    fun exportPublicKey(): String {
        val publicKey = getOrCreateKeyPair().public

        return PUBLIC_KEY_PREFIX +
            Base64.encodeToString(publicKey.encoded, Base64.NO_WRAP)
    }

    /**
     * Return the SHA-256 fingerprint of this device public key.
     */
    fun getFingerprint(): String {
        return fingerprint(getOrCreateKeyPair().public)
    }

    /**
     * Derive an ECDH shared secret using this device's private key
     * and another device's validated public key.
     */
    fun deriveSharedSecret(peerPublicKey: PublicKey): ByteArray {
        val localPair = getOrCreateKeyPair()

        val peerEcKey =
            peerPublicKey as? java.security.interfaces.ECPublicKey
                ?: throw IllegalArgumentException("对方公钥类型错误")

        require(peerEcKey.params.curve.field.fieldSize == 256) {
            "对方公钥必须使用 P-256"
        }

        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(localPair.private)
        agreement.doPhase(peerPublicKey, true)

        return agreement.generateSecret()
    }

    /**
     * Convenience method for an exported public-key string.
     */
    fun deriveSharedSecret(peerPublicKeyText: String): ByteArray {
        return deriveSharedSecret(decodePublicKey(peerPublicKeyText))
    }
}
