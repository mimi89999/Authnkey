package pl.lebihan.authnkey

/**
 * Common interface for FIDO transport (NFC or USB)
 */
interface FidoTransport {
    val transportType: TransportType
    val isConnected: Boolean

    /**
     * Verify that the transport connection is still active and usable.
     * Throws [AuthnkeyError.NotConnected] if the connection has been lost
     * (e.g. another app claimed the USB interface, or an NFC tag moved out of range).
     */
    @Throws(AuthnkeyError.NotConnected::class)
    fun reclaimConnection()

    /**
     * Sends [command] and waits for the authenticator's final response.
     *
     * Transports that support keepalives call [onKeepalive] for each recognized
     * update while the command is pending. The same status may repeat, and a
     * command may complete without any updates.
     *
     * The callback runs on the transport's I/O thread. Return promptly so the
     * transport can read the next USB packet or poll the NFC authenticator.
     *
     * @param command The CTAP command byte followed by any CBOR-encoded parameters.
     * @return The CTAP status byte followed by any response data.
     */
    @Throws(Exception::class)
    suspend fun sendCtapCommand(
        command: ByteArray,
        onKeepalive: (KeepaliveStatus) -> Unit = {},
    ): ByteArray

    fun close()
}
