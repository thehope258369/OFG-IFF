package com.thehope.ofgiff

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class OFGFileFormatTest {

    private fun sampleRecipient(fingerprint: ByteArray) =
        OFGFileFormat.RecipientRecord(
            fingerprint = fingerprint,
            ephemeralPublicKey = ByteArray(80) { 1 },
            wrapNonce = ByteArray(12) { 2 },
            wrappedFileKey = ByteArray(48) { 3 }
        )

    private fun sampleEnvelope() = OFGFileFormat.Envelope(
        recipients = listOf(sampleRecipient(ByteArray(32) { 4 })),
        payloadNonce = ByteArray(12) { 5 },
        encryptedPayload = ByteArray(32) { 6 }
    )

    @Test
    fun unsignedEnvelopeRoundTripsAfterSignatureAppend() {
        val unsigned = OFGFileFormat.encodeUnsigned(sampleEnvelope())
        val signature = ByteArray(8) { 7 }
        val complete = OFGFileFormat.appendSignature(unsigned, signature)

        val decoded = OFGFileFormat.decode(complete)

        assertArrayEquals(unsigned, decoded.signedContent)
        assertArrayEquals(signature, decoded.signature)
        assertEquals(1, decoded.envelope.recipients.size)
        assertArrayEquals(
            sampleEnvelope().encryptedPayload,
            decoded.envelope.encryptedPayload
        )
    }

    @Test
    fun duplicateRecipientFingerprintsAreRejected() {
        val fingerprint = ByteArray(32) { 9 }
        val envelope = sampleEnvelope().copy(
            recipients = listOf(
                sampleRecipient(fingerprint),
                sampleRecipient(fingerprint.copyOf())
            )
        )

        assertThrows(IllegalArgumentException::class.java) {
            OFGFileFormat.encodeUnsigned(envelope)
        }
    }

    @Test
    fun oversizedPayloadIsRejected() {
        val envelope = sampleEnvelope().copy(
            encryptedPayload = ByteArray(OFGFileFormat.MAX_PAYLOAD_BYTES + 17)
        )

        assertThrows(IllegalArgumentException::class.java) {
            OFGFileFormat.encodeUnsigned(envelope)
        }
    }

    @Test
    fun truncatedContainerIsRejected() {
        val complete = OFGFileFormat.appendSignature(
            OFGFileFormat.encodeUnsigned(sampleEnvelope()),
            ByteArray(8)
        )

        assertThrows(Exception::class.java) {
            OFGFileFormat.decode(complete.copyOf(complete.size - 1))
        }
    }
}
