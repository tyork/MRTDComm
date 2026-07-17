/// Abstracts the process by which keys and the initial SSC value is agreed
/// between chip and inspection system, as it differs between BAC and PACE.
protocol SecureSessionInitiator {
    
    /// Create a secure session between inspection system (app) and eMRTD chip, agreeing keys and initial SSC value.
    ///
    /// This is an asynchronous operation as it involves NFC-based communication between the two systems.
    /// - Throws: an error indicating that the secure session could not be created.
    /// - Returns: The keys and starting SSC value for the secure session.
    func startSecureSession() async throws -> SecureSessionParameters
}
