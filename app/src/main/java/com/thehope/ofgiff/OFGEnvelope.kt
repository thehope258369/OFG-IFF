
package com.thehope.ofgiff

import java.security.MessageDigest
import java.security.PublicKey

/**
 * OFG-IFF envelope creation and verification.
 *
 * This module connects:
 * - OFG binary file format
 * - AES-GCM payload encryption
 * - Per-device file-key wrapping
 * - Issuer digital signatures
 */
object OFGEnvelope {

    data class VerifiedEnvelope(
        val decoded: OFGFileFormat.DecodedEnvelope,
        val issuerFingerprint: String
    )

    /**
     * Create a signed OFG file for the supplied recipients.
     *
     * Each recipient entry contains:
     * - Exported device public key
     * - Expected SHA-256 fingerprint
     *
     * The issuer private key never leaves Android Keystore.
     */
    fun create(
        plaintext: ByteArray,
        recipients: List<Pair<String, String>>,
        issuerIdentity: IssuerIdentity
    ): ByteArray {

        require(plaintext.isNotEmpty()) {
            "原始文件不能为空"
        }

        require(
            plaintext.size <= OFGFileFormat.MAX_PAYLOAD_BYTES
        ) {
            "原始文件超过允许大小"
        }

        require(
            recipients.isNotEmpty() &&
                recipients.size <= OFGFileFormat.MAX_RECIPIENTS
        ) {
            "授权设备数量必须为 1 到 64"
        }

        val fingerprints = HashSet<String>()

        for ((_, fingerprint) in recipients) {
            require(fingerprint.length == 64) {
                "设备指纹格式无效"
            }

            require(
                fingerprints.add(fingerprint.uppercase())
            ) {
                "不能重复添加同一台设备"
            }
        }

        val fileKey = OFGCrypto.generateFileKey()

        try {
            val encrypted =
                OFGCrypto.encryptPayload(plaintext, fileKey)

            val recipientRecords =
                recipients.map { (publicKeyText, fingerprint) ->

                    val publicKey =
                        DeviceIdentity.decodePublicKey(publicKeyText)

                    OFGCrypto.wrapFileKey(
                        fileKey = fileKey,
                        recipientPublicKey = publicKey,
                        recipientFingerprint = fingerprint
                    )
                }

            val envelope = OFGFileFormat.Envelope(
                recipients = recipientRecords,
                payloadNonce = encrypted.nonce,
                encryptedPayload = encrypted.ciphertext
            )

            val unsigned =
                OFGFileFormat.encodeUnsigned(envelope)

            val signature =
                issuerIdentity.sign(unsigned)

            return OFGFileFormat.appendSignature(
                unsigned,
                signature
            )

        } finally {
            fileKey.fill(0)
        }
    }

    /**
     * Verify the issuer signature before decryption.
     *
     * The trusted issuer key must come from a trusted
     * source, not from the OFG file itself.
     */
    fun verify(
        fileBytes: ByteArray,
        trustedIssuerPublicKey: PublicKey
    ): VerifiedEnvelope {

        val decoded =
            OFGFileFormat.decode(fileBytes)

        val valid = IssuerIdentity.verify(
            signedContent = decoded.signedContent,
            signatureBytes = decoded.signature,
            issuerPublicKey = trustedIssuerPublicKey
        )

        require(valid) {
            "发行方签名验证失败，拒绝处理文件"
        }

        return VerifiedEnvelope(
            decoded = decoded,
            issuerFingerprint =
                IssuerIdentity.fingerprint(
                    trustedIssuerPublicKey
                )
        )
    }

    /**
     * Decrypt only after successful issuer verification.
     *
     * The recipient device must also have a matching
     * authorization record.
     */
    fun decrypt(
        fileBytes: ByteArray,
        trustedIssuerPublicKey: PublicKey,
        deviceIdentity: DeviceIdentity
    ): ByteArray {

        val verified = verify(
            fileBytes,
            trustedIssuerPublicKey
        )

        val envelope = verified.decoded.envelope

        val localFingerprint = hexToBytes(
            deviceIdentity.getFingerprint()
        )

        val matchingRecord =
            envelope.recipients.firstOrNull { record ->

                MessageDigest.isEqual(
                    record.fingerprint,
                    localFingerprint
                )
            } ?: throw SecurityException(
                "当前设备没有此文件的授权"
            )

        val fileKey = OFGCrypto.unwrapFileKey(
            matchingRecord,
            deviceIdentity
        )

        try {
            return OFGCrypto.decryptPayload(
                ciphertext = envelope.encryptedPayload,
                nonce = envelope.payloadNonce,
                fileKey = fileKey
            )
        } finally {
            fileKey.fill(0)
        }
    }

    private fun hexToBytes(hex: String): ByteArray {

        require(hex.length == 64) {
            "设备指纹格式无效"
        }

        return ByteArray(32) { index ->
            hex.substring(index * 2, index * 2 + 2)
                .toInt(16)
                .toByte()
        }
    }
}
