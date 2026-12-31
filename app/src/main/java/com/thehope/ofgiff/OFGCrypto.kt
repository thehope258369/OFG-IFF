
package com.thehope.ofgiff

import java.io.ByteArrayOutputStream
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * OFG-IFF cryptographic engine.
 *
 * AES-256-GCM payload encryption.
 * ECDH P-256 key agreement.
 * HKDF-SHA256 key derivation.
 * AES-256-GCM file-key wrapping.
 */
object OFGCrypto {

    private const val KEY_SIZE = 32
    private const val NONCE_SIZE = 12
    private const val TAG_BITS = 128

    private const val WRAP_INFO =
        "OFG-IFF-KEY-WRAP-v1"

    private val random = SecureRandom()

    private val hkdfSalt =
        "OFG-IFF-HKDF-SHA256-v1".toByteArray(Charsets.UTF_8)

    data class EncryptedPayload(
        val nonce: ByteArray,
        val ciphertext: ByteArray
    )

    /**
     * Generate a random 256-bit file encryption key.
     */
    fun generateFileKey(): ByteArray {
        return ByteArray(KEY_SIZE).also {
            random.nextBytes(it)
        }
    }

    /**
     * Encrypt the original IFF payload.
     */
    fun encryptPayload(
        plaintext: ByteArray,
        fileKey: ByteArray
    ): EncryptedPayload {

        require(plaintext.size <= OFGFileFormat.MAX_PAYLOAD_BYTES) {
            "原始文件超过允许大小"
        }

        require(fileKey.size == KEY_SIZE) {
            "文件密钥长度必须为 32 字节"
        }

        val nonce = ByteArray(NONCE_SIZE)
        random.nextBytes(nonce)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")

        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(fileKey, "AES"),
            GCMParameterSpec(TAG_BITS, nonce)
        )

        val ciphertext = cipher.doFinal(plaintext)

        return EncryptedPayload(nonce, ciphertext)
    }

    /**
     * Decrypt an encrypted IFF payload.
     *
     * Authentication failure causes decryption to fail.
     */
    fun decryptPayload(
        ciphertext: ByteArray,
        nonce: ByteArray,
        fileKey: ByteArray
    ): ByteArray {

        require(nonce.size == NONCE_SIZE) {
            "数据 nonce 长度无效"
        }

        require(fileKey.size == KEY_SIZE) {
            "文件密钥长度无效"
        }

        require(
            ciphertext.size in
                16..(OFGFileFormat.MAX_PAYLOAD_BYTES + 16)
        ) {
            "加密文件长度无效"
        }

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")

        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(fileKey, "AES"),
            GCMParameterSpec(TAG_BITS, nonce)
        )

        return cipher.doFinal(ciphertext)
    }

    /**
     * Wrap one file key for one recipient.
     *
     * The issuer generates a fresh ephemeral ECDH key pair
     * for every recipient.
     */
    fun wrapFileKey(
        fileKey: ByteArray,
        recipientPublicKey: PublicKey,
        recipientFingerprint: String
    ): OFGFileFormat.RecipientRecord {

        require(fileKey.size == KEY_SIZE) {
            "文件密钥长度无效"
        }

        require(isP256(recipientPublicKey)) {
            "接收设备公钥必须使用 P-256"
        }

        val actualFingerprint =
            DeviceIdentity.fingerprint(recipientPublicKey)

        require(
            actualFingerprint.equals(
                recipientFingerprint,
                ignoreCase = true
            )
        ) {
            "设备公钥与设备指纹不匹配"
        }

        val fingerprintBytes =
            hexToBytes(actualFingerprint)

        val ephemeralPair = generateEphemeralKeyPair()
        val sharedSecret = deriveEcdh(ephemeralPair, recipientPublicKey)
        try {
            val ephemeralBytes = ephemeralPair.public.encoded
            val wrappingKey = deriveWrappingKey(
                sharedSecret,
                fingerprintBytes,
                ephemeralBytes
            )
            try {
                val nonce = ByteArray(NONCE_SIZE)
                random.nextBytes(nonce)

                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(
                    Cipher.ENCRYPT_MODE,
                    SecretKeySpec(wrappingKey, "AES"),
                    GCMParameterSpec(TAG_BITS, nonce)
                )
                cipher.updateAAD(
                    buildAssociatedData(fingerprintBytes, ephemeralBytes)
                )

                val wrappedKey = cipher.doFinal(fileKey)
                return OFGFileFormat.RecipientRecord(
                    fingerprint = fingerprintBytes,
                    ephemeralPublicKey = ephemeralBytes,
                    wrapNonce = nonce,
                    wrappedFileKey = wrappedKey
                )
            } finally {
                wrappingKey.fill(0)
            }
        } finally {
            sharedSecret.fill(0)
        }
    }

    /**
     * Unwrap the file key on the authorized recipient device.
     */
    fun unwrapFileKey(
        record: OFGFileFormat.RecipientRecord,
        deviceIdentity: DeviceIdentity
    ): ByteArray {

        require(record.fingerprint.size == 32) {
            "设备指纹长度无效"
        }

        require(record.wrapNonce.size == NONCE_SIZE) {
            "授权 nonce 长度无效"
        }

        require(record.wrappedFileKey.size == 48) {
            "封装密钥长度无效"
        }

        val localFingerprint =
            hexToBytes(deviceIdentity.getFingerprint())

        require(
            MessageDigest.isEqual(
                localFingerprint,
                record.fingerprint
            )
        ) {
            "当前设备没有此文件的授权"
        }

        val ephemeralPublicKey =
            decodeEphemeralPublicKey(
                record.ephemeralPublicKey
            )

        val sharedSecret =
            deviceIdentity.deriveSharedSecret(
                ephemeralPublicKey
            )

        val wrappingKey = deriveWrappingKey(
            sharedSecret,
            record.fingerprint,
            record.ephemeralPublicKey
        )

        try {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")

    cipher.init(
        Cipher.DECRYPT_MODE,
        SecretKeySpec(wrappingKey, "AES"),
        GCMParameterSpec(
            TAG_BITS,
            record.wrapNonce
        )
    )

    cipher.updateAAD(
        buildAssociatedData(
            record.fingerprint,
            record.ephemeralPublicKey
        )
    )

    val fileKey = cipher.doFinal(record.wrappedFileKey)

    require(fileKey.size == KEY_SIZE) {
        fileKey.fill(0)
        throw IllegalArgumentException("解封装后的文件密钥长度错误")
    }

    return fileKey
} finally {
    sharedSecret.fill(0)
    wrappingKey.fill(0)
}
    }

    private fun generateEphemeralKeyPair(): KeyPair {
        val generator =
            KeyPairGenerator.getInstance("EC")

        generator.initialize(
                        ECGenParameterSpec("secp256r1"),
            random
        )

        return generator.generateKeyPair()
    }

    private fun deriveEcdh(
        localPair: KeyPair,
        peerPublicKey: PublicKey
    ): ByteArray {

        val agreement = KeyAgreement.getInstance("ECDH")

        agreement.init(localPair.private)
        agreement.doPhase(peerPublicKey, true)

        return agreement.generateSecret()
    }

    private fun decodeEphemeralPublicKey(
        encoded: ByteArray
    ): PublicKey {

        require(encoded.size in 80..512) {
            "临时公钥长度无效"
        }

        val publicKey = KeyFactory.getInstance("EC")
            .generatePublic(
                X509EncodedKeySpec(encoded)
            )

        require(isP256(publicKey)) {
            "临时公钥不是有效的 P-256 公钥"
        }

        return publicKey
    }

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

    private fun deriveWrappingKey(
        sharedSecret: ByteArray,
        fingerprint: ByteArray,
        ephemeralPublicKey: ByteArray
    ): ByteArray {

        val extractMac =
            Mac.getInstance("HmacSHA256")

        extractMac.init(
            SecretKeySpec(hkdfSalt, "HmacSHA256")
        )

        val pseudorandomKey = extractMac.doFinal(sharedSecret)
        val info = ByteArrayOutputStream().apply {
            write(WRAP_INFO.toByteArray(Charsets.UTF_8))
            write(fingerprint)
            write(ephemeralPublicKey)
        }.toByteArray()

        try {
            val expandMac = Mac.getInstance("HmacSHA256")
            expandMac.init(SecretKeySpec(pseudorandomKey, "HmacSHA256"))
            expandMac.update(info)
            expandMac.update(0x01.toByte())

            val output = expandMac.doFinal()
            try {
                return output.copyOf(KEY_SIZE)
            } finally {
                output.fill(0)
            }
        } finally {
            pseudorandomKey.fill(0)
            info.fill(0)
        }
    }

    private fun buildAssociatedData(
        fingerprint: ByteArray,
        ephemeralPublicKey: ByteArray
    ): ByteArray {

        return ByteArrayOutputStream().apply {
            write(
                "OFG-IFF-WRAP-AAD-v1"
                    .toByteArray(Charsets.UTF_8)
            )
            write(fingerprint)
            write(ephemeralPublicKey)
        }.toByteArray()
    }

    private fun hexToBytes(hex: String): ByteArray {

        require(hex.length == 64) {
            "设备指纹格式无效"
        }

        require(hex.all {
            it in '0'..'9' ||
                it in 'A'..'F' ||
                it in 'a'..'f'
        }) {
            "设备指纹包含非法字符"
        }

        return ByteArray(32) { index ->
            hex.substring(index * 2, index * 2 + 2)
                .toInt(16)
                .toByte()
        }
    }
}