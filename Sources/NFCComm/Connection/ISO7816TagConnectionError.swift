/// Failures when sending an ISO-7816 command.
public enum ISO7816TagConnectionError: Error, Equatable {
    /// The hardware this code is running on does not support NFC. Advise user the feature isn't available.
    case nfcNotAvailable
    /// An NFC session failed to start.
    case cannotStartSession
    /// Attempted to send a command when not connected (should not happen as ISO7816TagConnection will set up the connection before sending)
    case notConnected
    /// Multiple tags were detected on attempting connection, but only one tag can be used at a time. Advise user to avoid scanning multiple NFC tags at once.
    case multipleTagsFound
    /// A non-ISO-7816 tag was detected (unexpected). Advise user the tag isn't compatible.
    case unexpectedTagFound
    /// An unexpected internal error was found. This indicates an error in the library, please supply logs.
    case internalError
    /// An invalid command was sent, typically a request carrying too much data. The maximum request body length permitted is 65,536 bytes.
    case invalidCommand
    /// Tried to connect when not disconnected. This is an internal library error, please supply logs.
    case notDisconnected
    /// Tried to disconnect when already disconnecting. This is an internal library error, please supply logs.
    case disconnectionInProgress
    /// Connection attempt cancelled by a disconnect command. This is harmless but isn't expected.
    case cancelled
}
