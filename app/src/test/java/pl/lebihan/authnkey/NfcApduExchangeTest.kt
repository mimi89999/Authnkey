package pl.lebihan.authnkey

import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import pl.lebihan.authnkey.NfcTransport.TransportError
import java.io.IOException

class NfcApduExchangeTest {
    private class Card(vararg replies: String) {
        val requests = mutableListOf<String>()
        private val exchange = NfcApduExchange(transceive = { apdu, _ ->
            requests += apdu.toHex()
            replies[requests.lastIndex].hexToByteArray()
        })

        fun send(command: String) = runBlocking {
            exchange.send(command.hexToByteArray()).toHex()
        }
    }

    @Test
    fun immediateResponse() {
        val card = Card("00A09000")
        assertEquals("00A0", card.send("04"))
        assertEquals(listOf("80108000010400"), card.requests)
    }

    @Test
    fun pollBeforeReadingResponseFragments() {
        val card = Card("019100", "029100", "00A16100", "016101", "029000")
        assertEquals("00A10102", card.send("02A0"))
        assertEquals(
            listOf("801080000202A000", "8011000000", "8011000000", "00C0000000", "00C0000001"),
            card.requests
        )
    }

    @Test
    fun returnCtapErrorsAndThrowApduErrors() {
        assertEquals("2D", Card("029100", "2D9000").send("01"))
        val card = Card("019100", "6A86")
        assertThrows(TransportError.ApduError::class.java) { card.send("04") }
        assertEquals(2, card.requests.size)
    }

    @Test
    fun retryOnlyGetInfoWhenTheKeyRejectsP1() {
        for (error in listOf("6A86", "6B00")) {
            val card = Card(error, "00A09000", "009000")
            assertEquals("00A0", card.send("04"))
            assertEquals("00", card.send("01"))
            assertEquals(listOf("80108000010400", "80100000010400", "80100000010100"), card.requests)

            for (command in listOf("01", "02", "04A0", "06", "07")) {
                val other = Card(error)
                assertThrows(TransportError.ApduError::class.java) { other.send(command) }
                assertEquals(1, other.requests.size)
            }
        }
    }

    @Test
    fun rejectMalformedResponses() {
        for (reply in listOf("", "90", "9000", "9100", "039100", "01029100")) {
            assertThrows(TransportError.ProtocolViolation::class.java) { Card(reply).send("04") }
        }
        val legacy = Card("6B00", "019100")
        assertThrows(TransportError.ProtocolViolation::class.java) { legacy.send("04") }
        val fragments = Card("6101", "029100")
        assertThrows(TransportError.ProtocolViolation::class.java) { fragments.send("02") }
    }

    @Test
    fun keepShortAndExtendedLengths() {
        val card = Card("009000", "009000")
        card.send("42".repeat(255))
        card.send("42".repeat(256))
        assertEquals("80108000FF" + "42".repeat(255) + "00", card.requests[0])
        assertEquals("80108000000100" + "42".repeat(256) + "0000", card.requests[1])
    }

    @Test
    fun pollingDoesNotResetTheDeadline() {
        var time = 0L
        val timeouts = mutableListOf<Int>()
        var cancelled = false
        val exchange = NfcApduExchange(
            transceive = { apdu, timeout ->
                timeouts += timeout
                if (apdu.toHex() == "8011110000") {
                    cancelled = true
                    throw IOException("Tag lost during cancellation")
                }
                time += timeout.coerceAtMost(4900)
                "019100".hexToByteArray()
            },
            nowMillis = { time }
        )
        assertThrows(TransportError.ResponseTimeout::class.java) {
            runBlocking { exchange.send(byteArrayOf(1)) }
        }
        assertEquals(listOf(5000, 5000, 5000, 5000, 5000, 5000, 600, 500), timeouts)
    }

    @Test
    fun rejectLateRepliesAndStopEmptyFragments() {
        for (reply in listOf("009000", "6100")) {
            var time = 0L
            val exchange = NfcApduExchange(
                transceive = { _, _ ->
                    time = 30_000
                    reply.hexToByteArray()
                },
                nowMillis = { time }
            )
            assertThrows(TransportError.ResponseTimeout::class.java) {
                runBlocking { exchange.send(byteArrayOf(2)) }
            }
        }
    }

    @Test
    fun cancelOnlyThePendingCommand() = runBlocking {
        val requests = mutableListOf<String>()
        val operation = launch {
            val exchange = NfcApduExchange(transceive = { apdu, _ ->
                requests += apdu.toHex()
                coroutineContext.job.cancel()
                "029100".hexToByteArray()
            })
            exchange.send(byteArrayOf(2))
            fail("Cancellation was ignored")
        }
        operation.join()
        assertTrue(operation.isCancelled)
        assertEquals(listOf("80108000010200", "8011110000"), requests)
    }
}
