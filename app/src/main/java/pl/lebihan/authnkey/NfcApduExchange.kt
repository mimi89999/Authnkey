package pl.lebihan.authnkey

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import pl.lebihan.authnkey.NfcTransport.TransportError
import java.io.ByteArrayOutputStream
import java.io.IOException

internal const val NFC_TIMEOUT_MS = 5000
internal const val SW_NO_ERROR = 0x9000

internal fun ByteArray.apduStatusWord(): Int {
    if (size < 2) {
        throw TransportError.ProtocolViolation("Response of $size bytes carries no status word")
    }
    return ((this[size - 2].toInt() and 0xFF) shl 8) or (last().toInt() and 0xFF)
}

/** One exchange handler per selected FIDO applet. */
internal class NfcApduExchange(
    private val transceive: (ByteArray, Int) -> ByteArray,
    private val nowMillis: () -> Long = { System.nanoTime() / 1_000_000 }
) {
    private var polling = true

    suspend fun send(command: ByteArray): ByteArray {
        require(command.isNotEmpty())
        val context = currentCoroutineContext()
        val start = nowMillis()
        val data = ByteArrayOutputStream()
        var apdu = buildApdu(command)

        while (true) {
            val remaining = MAX_WAIT_MS - (nowMillis() - start)
            if (!context.isActive || remaining <= 0) {
                if (apdu[1] == NFCCTAP_GETRESPONSE) cancelPendingCommand()
                context.ensureActive()
                throw TransportError.ResponseTimeout()
            }

            val response = try {
                transceive(apdu, minOf(remaining.toInt(), NFC_TIMEOUT_MS))
            } catch (e: IOException) {
                context.ensureActive()
                if (nowMillis() - start >= MAX_WAIT_MS) throw TransportError.ResponseTimeout()
                throw e
            }
            val sw = response.apduStatusWord()

            // Some keys reject the P1 bit. Only retry the initial, read-only GetInfo.
            if (polling && apdu[1] == NFCCTAP_MSG && response.size == 2 &&
                (sw == 0x6A86 || sw == 0x6B00) &&
                command.contentEquals(CTAP.buildCommand(CTAP.CMD_GET_INFO))) {
                polling = false
                apdu = buildApdu(command)
                continue
            }

            // CTAP 2.3 §11.3.7.2. Status updates precede the response, never its fragments.
            if (sw == SW_STATUS) {
                // 01 = processing, 02 = user presence needed.
                if (!polling || apdu[1] == GET_RESPONSE || response.size != 3 ||
                    response[0].toInt() !in 1..2) {
                    throw TransportError.ProtocolViolation("Invalid NFC status update")
                }
                // Poll immediately, within 100 ms of the status update.
                apdu = POLL
                continue
            }

            context.ensureActive()
            if (nowMillis() - start >= MAX_WAIT_MS) throw TransportError.ResponseTimeout()
            if (sw != SW_NO_ERROR && (sw and 0xFF00) != SW1_MORE_DATA) {
                throw TransportError.ApduError(sw)
            }
            if (response.size - 2 > 0xFFFF - data.size()) {
                throw TransportError.ProtocolViolation("Response exceeds the APDU limit of 65535 bytes")
            }
            data.write(response, 0, response.size - 2)
            if (sw == SW_NO_ERROR) {
                if (data.size() == 0) throw TransportError.ProtocolViolation("Missing CTAP status")
                return data.toByteArray()
            }

            // ISO 7816-4 GET RESPONSE uses SW2 as Le, including 00 for 256 bytes.
            apdu = byteArrayOf(0x00, GET_RESPONSE, 0x00, 0x00, sw.toByte())
        }
    }

    private fun cancelPendingCommand() {
        try {
            transceive(CANCEL, 500)
        } catch (_: IOException) {
            // The tag may already be gone. Preserve the original cancellation or timeout.
        }
    }

    private fun buildApdu(ctapData: ByteArray): ByteArray {
        // NFCCTAP_MSG (CTAP 2.3 §11.3.7.1)
        val apdu = mutableListOf<Byte>()
        apdu.add(0x80.toByte())  // CLA
        apdu.add(NFCCTAP_MSG)    // INS
        apdu.add(if (polling) 0x80.toByte() else 0)  // P1: NFCCTAP_GETRESPONSE
        apdu.add(0x00)           // P2

        // Lc (length of data) - extended length encoding if needed
        if (ctapData.size <= 255) {
            apdu.add(ctapData.size.toByte())
        } else {
            apdu.add(0x00)
            apdu.add((ctapData.size shr 8).toByte())
            apdu.add((ctapData.size and 0xFF).toByte())
        }

        // Data
        apdu.addAll(ctapData.toList())

        // Le (expected response length) - request maximum
        if (ctapData.size <= 255) {
            apdu.add(0x00)  // Le = 256
        } else {
            apdu.add(0x00)
            apdu.add(0x00)  // Le = 65536
        }

        return apdu.toByteArray()
    }

    private companion object {
        const val MAX_WAIT_MS = 30_000L // Same overall wait as the USB transport
        const val SW_STATUS = 0x9100
        const val SW1_MORE_DATA = 0x6100
        const val NFCCTAP_MSG: Byte = 0x10
        const val NFCCTAP_GETRESPONSE: Byte = 0x11
        val GET_RESPONSE = 0xC0.toByte()
        val POLL = byteArrayOf(0x80.toByte(), NFCCTAP_GETRESPONSE, 0x00, 0x00, 0x00)
        val CANCEL = byteArrayOf(0x80.toByte(), NFCCTAP_GETRESPONSE, 0x11, 0x00, 0x00)
    }
}
