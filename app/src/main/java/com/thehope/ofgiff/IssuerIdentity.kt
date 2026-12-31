
package com.thehope.ofgiff

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec

/**
 * OFG-IFF issuer signing identity.
 *
 * The issuer private key remains inside Android Keystore.
 * Only the public key can be exported.
 */
class IssuerIdentity(
    private val alias: String = DEFAULT_ALIAS
) {

    companion object {
        private const val DEFAULT_ALIAS =
            "ofg_iff_issuer_signing_v1"

        private const val PUBLIC_KEY_PREFIX =
            "OFG-ISSUER-1:"

        private const val MIN_KEY_SIZE = 80
        private const val MAX_KEY_SIZE = 512

        private const val MIN_SIGNATURE_SIZE = 8
        private const val MAX_SIGNATURE_SIZE = 144

        private fun openKeyStore(): KeyStore {
            return KeyStore.getInstance("AndroidKeyStore").apply {
                load(null)
            }
        }

        /**
         * Decode and validate an exported issuer public key.
         */
        fun decodePublicKey(text: String): PublicKey {

            require(text.startsWith(PUBLIC_KEY_PREFIX)) {
                "不是有效的 OFG-IFF 发行方公钥"
            }

            val encoded = try {
                Base64.decode(
                    text.removePrefix(PUBLIC_KEY_PREFIX).trim(),
                    Base64.DEFAULT
                )
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException(
                    "发行方公钥编码无效",
                    e
                )
            }

            require(encoded.size in MIN_KEY_SIZE..MAX_KEY_SIZE) {
                "发行方公钥长度无效"
            }

            val publicKey = KeyFactory.getInstance("EC")
                .generatePublic(
                    X509EncodedKeySpec(encoded)
                )

            require(isP256(publicKey)) {
                "发行方公钥必须使用 P-256"
            }

            return publicKey
        }

        /**
         * Verify an ECDSA-SHA256 signature.
         *
         * The caller must supply a trusted issuer public key.
         */
        fun verify(
            signedContent: ByteArray,
            signatureBytes: ByteArray,
            issuerPublicKey: PublicKey
        ): Boolean {

            require(
                signatureBytes.size in
                    MIN_SIGNATURE_SIZE..MAX_SIGNATURE_SIZE
            ) {
                "数字签名长度无效"
            }

            require(isP256(issuerPublicKey)) {
                "发行方公钥不是有效的 P-256 公钥"
            }

            val verifier =
                Signature.getInstance("SHA256withECDSA")

            verifier.initVerify(issuerPublicKey)
            verifier.update(signedContent)

            return verifier.verify(signatureBytes)
        }

        /**
         * SHA-256 fingerprint of the issuer public key.
         */
        fun fingerprint(publicKey: PublicKey): String {

            val digest = MessageDigest.getInstance("SHA-256")
                .digest(publicKey.encoded)

            return digest.joinToString("") {
                "%02X".format(it)
            }
        }

        /**
         * Strict P-256 parameter comparison.
         */
        private fun isP256(publicKey: PublicKey): Boolean {

            val ecKey =
                publicKey as? java.security.interfaces.ECPublicKey
                    ?: return false

            val parameters =
                AlgorithmParameters.getInstance("EC")

            parameters.init(
                ECGenParameterSpec("secp256r1")
            )

            val expected =
                parameters.getParameterSpec(
                    ECParameterSpec::class.java
                )

            val actual = ecKey.params

            return actual.curve == expected.curve &&
                actual.generator == expected.generator &&
                actual.order == expected.order &&
                actual.cofactor == expected.cofactor
        }
    }

    /**
     * Return the existing issuer key pair or create it.
     */
    fun getOrCreateKeyPair(): KeyPair {

        val keyStore = openKeyStore()

        if (keyStore.containsAlias(alias)) {

            val certificate = keyStore.getCertificate(alias)
                ?: throw IllegalStateException(
                    "发行方公钥证书不存在"
                )

            val privateKey =
                keyStore.getKey(alias, null) as? PrivateKey
                    ?: throw IllegalStateException(
                        "发行方私钥无法读取"
                    )

            return KeyPair(
                certificate.publicKey,
                privateKey
            )
        }

        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            "AndroidKeyStore"
        )

        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN
        )
            .setAlgorithmParameterSpec(
                ECGenParameterSpec("secp256r1")
            )
            .setDigests(
                KeyProperties.DIGEST_SHA256
            )
            .setUserAuthenticationRequired(false)
            .build()

        generator.initialize(spec)

        return generator.generateKeyPair()
    }

    /**
     * Sign the exact unsigned envelope bytes.
     */
    fun sign(signedContent: ByteArray): ByteArray {

        require(signedContent.isNotEmpty()) {
            "待签名内容不能为空"
        }

        require(
            signedContent.size <=
                OFGFileFormat.MAX_PAYLOAD_BYTES + 65536
        ) {
            "待签名内容过大"
        }

        val privateKey = getOrCreateKeyPair().private

        val signer =
            Signature.getInstance("SHA256withECDSA")

        signer.initSign(privateKey)
        signer.update(signedContent)

        return signer.sign()
    }

    /**
     * Export public key only.
     * No private key material is exported.
     */
    fun exportPublicKey(): String {

        val publicKey = getOrCreateKeyPair().public

        return PUBLIC_KEY_PREFIX +
            Base64.encodeToString(
                publicKey.encoded,
                Base64.NO_WRAP
            )
    }

    /**
     * Return the issuer public-key fingerprint.
     */
    fun getFingerprint(): String {

        return fingerprint(
            getOrCreateKeyPair().public
        )
    }
}
