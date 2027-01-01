package pl.lebihan.authnkey

/**
 * Progress reported by an authenticator while a CTAP command is pending.
 *
 * The codes are the same for USB (CTAP 2.3 §11.2.9.1.7) and NFC (§11.3.5.2).
 */
enum class KeepaliveStatus(private val code: Int) {
    /** The authenticator is processing the command. */
    Processing(1),

    /** The authenticator is waiting for the user to confirm presence, e.g. by touching the key. */
    UserPresenceNeeded(2);

    internal companion object {
        /**
         * Returns the status for [code], or `null` if the code is unknown.
         * An unrecognized keepalive still indicates that the command is pending.
         */
        fun fromCode(code: Byte): KeepaliveStatus? = entries.find { it.code == code.toInt() }
    }
}
