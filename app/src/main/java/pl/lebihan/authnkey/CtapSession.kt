package pl.lebihan.authnkey

/**
 * A CTAP session attached to a connected [FidoTransport]. Exposes CTAP
 * operations against a FIDO authenticator.
 *
 * [deviceInfo] holds the last successfully read GetInfo response.
 * Call [refreshDeviceInfo] after operations that may change it.
 */
class CtapSession private constructor(
    val transport: FidoTransport,
    deviceInfo: DeviceInfo,
) {
    val transportType: TransportType get() = transport.transportType
    val isConnected: Boolean get() = transport.isConnected

    var deviceInfo: DeviceInfo = deviceInfo
        private set

    /** Re-reads GetInfo. On failure, closes the transport and throws. */
    suspend fun refreshDeviceInfo() {
        try {
            deviceInfo = readDeviceInfo(transport)
        } catch (e: Throwable) {
            transport.close()
            throw e
        }
    }

    /**
     * Sends a raw CTAP [command] and returns the response, including its status byte.
     *
     * [onKeepalive] receives progress updates for this command only. See
     * [FidoTransport.sendCtapCommand] for callback timing and threading.
     */
    suspend fun sendCtapCommand(
        command: ByteArray,
        onKeepalive: (KeepaliveStatus) -> Unit = {},
    ): ByteArray = transport.sendCtapCommand(command, onKeepalive)

    fun reclaimConnection() = transport.reclaimConnection()

    fun close() = transport.close()

    companion object {
        suspend fun attach(transport: FidoTransport): CtapSession {
            try {
                val deviceInfo = readDeviceInfo(transport)
                return CtapSession(transport, deviceInfo)
            } catch (e: Throwable) {
                transport.close()
                throw e
            }
        }

        private suspend fun readDeviceInfo(transport: FidoTransport): DeviceInfo {
            val response = transport.sendCtapCommand(CTAP.buildCommand(CTAP.CMD_GET_INFO))
            return CTAP.parseGetInfoStructured(response).getOrThrow()
        }
    }
}
