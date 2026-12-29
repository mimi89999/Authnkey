package pl.lebihan.authnkey

import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class UsbKeepaliveTest {
    private var time = 0L
    private var timeout = 0
    private var packet: ByteArray? = null
    private val reader = UsbTransport.ResponseReader(1, {
        timeout = it
        packet
    }, { time })

    private fun readAt(ms: Long, frame: String? = null, isFirst: Boolean = true): ByteArray? {
        time = ms
        packet = frame?.hexToByteArray()
        return runBlocking { reader.read(isFirst) }
    }

    @Test
    fun timelyKeepaliveAllowsALateResponse() {
        assertNull(readAt(29_999, "00000001BB000102"))
        assertEquals(1, timeout)
        val response = "0000000190000100"
        assertEquals(response, readAt(32_000, response)?.toHex())
        assertEquals(5000, timeout)
    }

    @Test
    fun repeatedUpdatesCannotRestartTheClock() {
        assertNull(readAt(100, "00000001BB000101"))
        assertNull(readAt(119_999, "00000001BB000102"))
        assertEquals(1, timeout)
        assertThrows(UsbTransport.TransportError.ResponseTimeout::class.java) { readAt(120_000) }
    }

    @Test
    fun silenceOtherChannelsAndInvalidUpdatesKeepTheShortTimeout() {
        assertNull(readAt(5000))
        assertNull(readAt(6000, "00000002BB000101"))
        assertNull(readAt(7000, "00000001BB"))
        assertNull(readAt(8000, "00000001BB000201"))
        assertNull(readAt(9000, "00000001BB000103"))
        assertNull(readAt(10_000, "00000001BB000101", isFirst = false))
        assertThrows(UsbTransport.TransportError.ResponseTimeout::class.java) { readAt(30_000) }
    }

    @Test
    fun lateKeepaliveCannotReviveAnExpiredRequest() {
        val late = UsbTransport.ResponseReader(1, {
            time = 30_000
            "00000001BB000102".hexToByteArray()
        }, { time })
        assertThrows(UsbTransport.TransportError.ResponseTimeout::class.java) {
            runBlocking { late.read(true) }
        }
    }

    @Test
    fun hidErrorEndsTheExtendedWait() {
        assertNull(readAt(100, "00000001BB000102"))
        assertThrows(UsbTransport.TransportError.HidError::class.java) { readAt(31_000, "00000001BF000106") }
    }

    @Test
    fun cancellationDuringRead() = runBlocking {
        val job = launch {
            val cancelled = UsbTransport.ResponseReader(1, {
                coroutineContext.job.cancel()
                "00000001BB000102".hexToByteArray()
            })
            cancelled.read(true)
            fail("Cancellation was ignored")
        }
        job.join()
        assertTrue(job.isCancelled)
    }
}
