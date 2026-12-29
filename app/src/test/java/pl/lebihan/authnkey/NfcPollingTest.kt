package pl.lebihan.authnkey

import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException

class NfcPollingTest {
    @Test
    fun pollUntilTheFirstResponseFragment() = runBlocking {
        val replies = listOf("029100", "00A16102")
        val requests = mutableListOf<String>()
        val response = NfcTransport.poll("019100".hexToByteArray(), { apdu, timeout ->
            assertEquals(5000, timeout)
            requests += apdu.toHex()
            replies[requests.lastIndex].hexToByteArray()
        })
        assertEquals(listOf("8011000000", "8011000000"), requests)
        assertEquals("00A16102", response.toHex())
    }

    @Test
    fun rejectMalformedUpdatesWithoutPolling() {
        for (update in listOf("9100", "039100", "01029100")) {
            assertThrows(NfcTransport.TransportError.ProtocolViolation::class.java) {
                runBlocking {
                    NfcTransport.poll(update.hexToByteArray(), { _, _ -> error("Unexpected poll") })
                }
            }
        }
    }

    @Test
    fun pollingCanSucceedAfterThirtySeconds() = runBlocking {
        var time = 0L
        val response = NfcTransport.poll("029100".hexToByteArray(), { apdu, timeout ->
            assertEquals("8011000000", apdu.toHex())
            assertEquals(5000, timeout)
            time += 4000
            if (time < 32_000) "029100".hexToByteArray() else "009000".hexToByteArray()
        }, { time })
        assertEquals("009000", response.toHex())
    }

    @Test
    fun updatesDoNotRestartTheDeadline() {
        var time = 0L
        val timeouts = mutableListOf<Int>()
        assertThrows(NfcTransport.TransportError.ResponseTimeout::class.java) {
            runBlocking {
                NfcTransport.poll("019100".hexToByteArray(), { apdu, timeout ->
                    timeouts += timeout
                    if (apdu.toHex() == "8011110000") throw IOException("Tag lost")
                    time += minOf(timeout, 4900)
                    "029100".hexToByteArray()
                }, { time })
            }
        }
        assertEquals(120_000L, time)
        assertEquals(List(24) { 5000 } + listOf(2400, 500), timeouts)
    }

    @Test
    fun cancelAfterAnUpdate() = runBlocking {
        val requests = mutableListOf<String>()
        val job = launch {
            NfcTransport.poll("019100".hexToByteArray(), { apdu, _ ->
                requests += apdu.toHex()
                coroutineContext.job.cancel()
                "029100".hexToByteArray()
            })
            fail("Cancellation was ignored")
        }
        job.join()
        assertTrue(job.isCancelled)
        assertEquals(listOf("8011000000", "8011110000"), requests)
    }
}
