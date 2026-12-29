package pl.lebihan.authnkey

import android.nfc.Tag
import android.nfc.TagLostException
import android.nfc.tech.IsoDep
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * FIDO transport over NFC using ISO 7816-4 APDUs
 */
class NfcTransport private constructor(private val isoDep: IsoDep) : FidoTransport {

    sealed class TransportError(message: String) : Exception(message) {
        class UnsupportedTransceiveLength(length: Int) :
            TransportError("Unsupported NFC transceive length: $length bytes")

        class ProtocolViolation(detail: String) :
            TransportError("ISO 7816-4 protocol violation: $detail")

        class ResponseTimeout :
            TransportError("Timed out waiting for a response from the security key")

        class MessageTooLarge(size: Int, limit: Int) :
            TransportError("Message of $size bytes exceeds the APDU limit of $limit bytes")

        class ApduError(sw: Int) : TransportError(
            "APDU error: ${label(sw)} (0x${sw.toString(16).padStart(4, '0')})"
        ) {
            private companion object {
                fun label(sw: Int) = when (sw) {
                    0x6300 -> "AUTHENTICATION_FAILED"
                    0x6700 -> "WRONG_LENGTH"
                    0x6881 -> "LOGICAL_CHANNEL_NOT_SUPPORTED"
                    0x6884 -> "COMMAND_CHAINING_NOT_SUPPORTED"
                    0x6982 -> "SECURITY_STATUS_NOT_SATISFIED"
                    0x6984 -> "REFERENCE_DATA_INVALID"
                    0x6985 -> "CONDITIONS_NOT_SATISFIED"
                    0x6A80 -> "WRONG_DATA"
                    0x6A81 -> "FUNCTION_NOT_SUPPORTED"
                    0x6A82 -> "FILE_NOT_FOUND"
                    0x6A86 -> "INCORRECT_P1P2"
                    0x6B00 -> "WRONG_P1P2"
                    0x6D00 -> "INS_NOT_SUPPORTED"
                    0x6E00 -> "CLA_NOT_SUPPORTED"
                    0x6F00 -> "NO_PRECISE_DIAGNOSIS"
                    else -> when (sw and 0xFF00) {
                        0x6C00 -> "WRONG_LE"
                        else -> "UNKNOWN"
                    }
                }
            }
        }
    }

    override val transportType = TransportType.NFC

    override val isConnected: Boolean
        get() = try {
            isoDep.isConnected
        } catch (e: SecurityException) {
            false
        }

    // CLA, INS, P1, P2, a 3 byte Lc and a 2 byte Le have to fit alongside the payload
    private val maxMessageSize = minOf(isoDep.maxTransceiveLength - 9, 0xFFFF)

    private val exchange = NfcApduExchange(::transceive)
    private val exchangeMutex = Mutex()
    private var transceiveTimeout = 0

    override fun reclaimConnection() {
        if (!isConnected) {
            throw AuthnkeyError.NotConnected()
        }
    }

    private fun transceive(apdu: ByteArray, timeout: Int): ByteArray {
        try {
            if (timeout != transceiveTimeout) {
                isoDep.timeout = timeout
                transceiveTimeout = timeout
            }
            return isoDep.transceive(apdu)
        } catch (e: Exception) {
            throw e as? TagLostException
                ?: TagLostException("NFC transfer failed").apply { initCause(e) }
        }
    }

    private suspend fun selectFidoApplet() = withContext(Dispatchers.IO) {
        val sw = transceive(SELECT_FIDO_APPLET, NFC_TIMEOUT_MS).apduStatusWord()

        if (sw == SW_FILE_NOT_FOUND || sw == SW_APPLET_SELECT_FAILED) {
            throw AuthnkeyError.FidoAppletNotFound()
        }

        if (sw != SW_NO_ERROR) {
            throw TransportError.ApduError(sw)
        }
    }

    override suspend fun sendCtapCommand(command: ByteArray): ByteArray = withContext(Dispatchers.IO) {
        if (command.size > maxMessageSize) {
            throw TransportError.MessageTooLarge(command.size, maxMessageSize)
        }

        // A poll belongs to the last command sent on this connection.
        exchangeMutex.withLock {
            try {
                exchange.send(command)
            } catch (e: Exception) {
                // An APDU error is a complete reply. An interrupted exchange may still be pending.
                if (e !is TransportError.ApduError) close()
                ensureActive()
                throw e
            }
        }
    }

    override fun close() {
        try {
            isoDep.close()
        } catch (e: Exception) {
            // Ignore
        }
    }

    companion object {
        private const val SW_FILE_NOT_FOUND = 0x6A82
        private const val SW_APPLET_SELECT_FAILED = 0x6999

        // FIDO Alliance AID
        private val SELECT_FIDO_APPLET = byteArrayOf(
            0x00, 0xA4.toByte(), 0x04, 0x00,  // SELECT command
            0x08,                              // Length of AID
            0xA0.toByte(), 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01,  // FIDO AID
            0x00                               // Le
        )

        /**
         * Connect to a FIDO NFC device via the given NFC tag.
         * Opens the ISO-DEP connection and selects the FIDO applet.
         */
        suspend fun connect(tag: Tag): NfcTransport {
            val isoDep = IsoDep.get(tag) ?: throw AuthnkeyError.NotIsoDepTag()

            if (isoDep.maxTransceiveLength < SELECT_FIDO_APPLET.size) {
                throw TransportError.UnsupportedTransceiveLength(isoDep.maxTransceiveLength)
            }

            if (!isoDep.isConnected) {
                isoDep.connect()
            }

            val transport = NfcTransport(isoDep)

            try {
                transport.selectFidoApplet()
            } catch (e: Exception) {
                transport.close()
                throw e
            }
            return transport
        }
    }
}
