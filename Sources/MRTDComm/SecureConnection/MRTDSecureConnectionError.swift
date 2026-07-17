/// An error in the secure connection logic (unexpected)
enum MRTDSecureConnectionError: Error {
    /// Unexpected case when attempting to send a secure message over an insecure connection. This is an internal logic failure.
    case noSecureSession
    case secureSessionInvalid
    case missingSecureResponse
    case unknownError
    case unsupportedPasswordType
}
