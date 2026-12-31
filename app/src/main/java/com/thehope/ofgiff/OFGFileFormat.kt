
package com.thehope.ofgiff

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

/**
 * OFG-IFF version 1 binary container format.
 *
 * All integer fields use big-endian byte order.
 *
 * Layout:
 * MAGIC
 * recipient count
 * recipient records
 * payload nonce
 * payload length
 * encrypted payload
 * signature length
 * signature
 */
object OFGFileFormat {

    private val MAGIC = byteArrayOf(
        0x4F, 0x46, 0x47, 0x49,
        0x46, 0x46, 0x30, 0x31
    )

    const val MAX_RECIPIENTS = 64
const val MAX_PAYLOAD_BYTES = 128 * 1024 * 1024

const val MAX_CONTAINER_BYTES =
    MAX_PAYLOAD_BYTES + 16 +
    64 * (32 + 2 + 512 + 12 + 48) +
    8 + 2 + 12 + 4 + 2 + 144

    private const val FINGERPRINT_SIZE = 32
    private const val NONCE_SIZE = 12
    private const val WRAPPED_KEY_SIZE = 48

    private const val MIN_PUBLIC_KEY_SIZE = 80
    private const val MAX_PUBLIC_KEY_SIZE = 512

    private const val MIN_SIGNATURE_SIZE = 8
    private const val MAX_SIGNATURE_SIZE = 144

    data class RecipientRecord(
        val fingerprint: ByteArray,
        val ephemeralPublicKey: ByteArray,
        val wrapNonce: ByteArray,
        val wrappedFileKey: ByteArray
    )

    data class Envelope(
        val recipients: List<RecipientRecord>,
        val payloadNonce: ByteArray,
        val encryptedPayload: ByteArray
    )

    data class DecodedEnvelope(
        val envelope: Envelope,
        val signedContent: ByteArray,
        val signature: ByteArray
    )

    /**
     * Serialize the envelope without its signature.
     *
     * The returned bytes are exactly the bytes that the
     * issuer must sign using ECDSA.
     */
    fun encodeUnsigned(envelope: Envelope): ByteArray {
        validateEnvelope(envelope)

        val output = ByteArrayOutputStream()
        val data = DataOutputStream(output)

        data.write(MAGIC)
        data.writeShort(envelope.recipients.size)

        for (recipient in envelope.recipients) {
            data.write(recipient.fingerprint)

            data.writeShort(recipient.ephemeralPublicKey.size)
            data.write(recipient.ephemeralPublicKey)

            data.write(recipient.wrapNonce)
            data.write(recipient.wrappedFileKey)
        }

        data.write(envelope.payloadNonce)
        data.writeInt(envelope.encryptedPayload.size)
        data.write(envelope.encryptedPayload)

        data.flush()
        return output.toByteArray()
    }

    /**
     * Append an ECDSA signature to previously encoded content.
     */
    fun appendSignature(
        signedContent: ByteArray,
        signature: ByteArray
    ): ByteArray {
        require(signedContent.size <= MAX_PAYLOAD_BYTES + 65536) {
            "签名内容过大"
        }

        require(signature.size in MIN_SIGNATURE_SIZE..MAX_SIGNATURE_SIZE) {
            "签名长度无效"
        }

        require(signedContent.size >= MAGIC.size) {
            "签名内容无效"
        }

        require(
            signedContent.copyOfRange(0, MAGIC.size)
                .contentEquals(MAGIC)
        ) {
            "文件头无效"
        }

        val output = ByteArrayOutputStream()
        val data = DataOutputStream(output)

        data.write(signedContent)
        data.writeShort(signature.size)
        data.write(signature)

        data.flush()
        return output.toByteArray()
    }

    /**
     * Decode and structurally validate a complete OFG file.
     *
     * Signature verification must be performed separately
     * before trusting or decrypting the envelope.
     */
    fun decode(fileBytes: ByteArray): DecodedEnvelope {
        require(fileBytes.size <= MAX_PAYLOAD_BYTES + 65536) {
            "OFG 文件超过允许大小"
        }

        require(fileBytes.size >= 8 + 2 + 12 + 4 + 2 + 8) {
            "OFG 文件太短"
        }

        val inputBytes = ByteArrayInputStream(fileBytes)
        val input = DataInputStream(inputBytes)

        val magic = ByteArray(MAGIC.size)
        input.readFully(magic)

        require(magic.contentEquals(MAGIC)) {
            "不是有效的 OFG-IFF 文件"
        }

        val recipientCount = input.readUnsignedShort()

        require(recipientCount in 1..MAX_RECIPIENTS) {
            "授权设备数量无效"
        }

        val recipients = ArrayList<RecipientRecord>(recipientCount)
        val fingerprints = HashSet<String>()

        repeat(recipientCount) {
            val fingerprint = ByteArray(FINGERPRINT_SIZE)
            input.readFully(fingerprint)

            val fingerprintText = fingerprint.joinToString("") {
                "%02X".format(it)
            }

            require(fingerprints.add(fingerprintText)) {
                "存在重复的设备授权记录"
            }

            val publicKeyLength = input.readUnsignedShort()

            require(
                publicKeyLength in
                    MIN_PUBLIC_KEY_SIZE..MAX_PUBLIC_KEY_SIZE
            ) {
                "临时公钥长度无效"
            }

            val ephemeralPublicKey = ByteArray(publicKeyLength)
            input.readFully(ephemeralPublicKey)

            val wrapNonce = ByteArray(NONCE_SIZE)
            input.readFully(wrapNonce)

            val wrappedFileKey = ByteArray(WRAPPED_KEY_SIZE)
            input.readFully(wrappedFileKey)

            recipients.add(
                RecipientRecord(
                    fingerprint,
                    ephemeralPublicKey,
                    wrapNonce,
                    wrappedFileKey
                )
            )
        }

        val payloadNonce = ByteArray(NONCE_SIZE)
        input.readFully(payloadNonce)

        val payloadLength = input.readInt()

        require(
            payloadLength in 16..(MAX_PAYLOAD_BYTES + 16)
        ) {
            "加密数据长度无效"
        }

        val encryptedPayload = ByteArray(payloadLength)
        input.readFully(encryptedPayload)

        // Capture the exact bytes covered by the signature.
        val signedLength = fileBytes.size - inputBytes.available()
        val signedContent = fileBytes.copyOfRange(0, signedLength)

        val signatureLength = input.readUnsignedShort()

        require(
            signatureLength in MIN_SIGNATURE_SIZE..MAX_SIGNATURE_SIZE
        ) {
            "签名长度无效"
        }

        require(inputBytes.available() == signatureLength) {
            "文件尾部长度不正确"
        }

        val signature = ByteArray(signatureLength)
        input.readFully(signature)

        require(inputBytes.available() == 0) {
            "文件包含多余数据"
        }

        val envelope = Envelope(
            recipients = recipients,
            payloadNonce = payloadNonce,
            encryptedPayload = encryptedPayload
        )

        validateEnvelope(envelope)

        return DecodedEnvelope(
            envelope = envelope,
            signedContent = signedContent,
            signature = signature
        )
    }

    private fun validateEnvelope(envelope: Envelope) {
        require(envelope.recipients.size in 1..MAX_RECIPIENTS) {
            "授权设备数量必须为 1 到 64"
        }

        require(envelope.payloadNonce.size == NONCE_SIZE) {
            "数据 nonce 长度无效"
        }

        require(
            envelope.encryptedPayload.size in
                16..(MAX_PAYLOAD_BYTES + 16)
        ) {
            "加密数据长度无效"
        }

        val fingerprints = HashSet<String>()

        for (recipient in envelope.recipients) {
            require(recipient.fingerprint.size == FINGERPRINT_SIZE) {
                "设备指纹长度无效"
            }

            require(
                recipient.ephemeralPublicKey.size in
                    MIN_PUBLIC_KEY_SIZE..MAX_PUBLIC_KEY_SIZE
            ) {
                "临时公钥长度无效"
            }

            require(recipient.wrapNonce.size == NONCE_SIZE) {
                "授权密钥 nonce 长度无效"
            }

            require(
                recipient.wrappedFileKey.size == WRAPPED_KEY_SIZE
            ) {
                "封装密钥长度无效"
            }

            val fingerprintText =
                recipient.fingerprint.joinToString("") {
                    "%02X".format(it)
                }

            require(fingerprints.add(fingerprintText)) {
                "存在重复的设备指纹"
            }
        }
    }
}
 