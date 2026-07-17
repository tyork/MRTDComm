/// Outcome of session initiation between the inspection system (this app) and the eMRTD chip.
struct SecureSessionParameters {
    
    /// The agreed keys for APDU encryption and for generating MACs.
    let keys: SecureSessionKeys
    
    /// The initial value of the secure sequence counter as agreed between the inspection system and the chip.
    ///
    /// The SSC is incremented before sending a command and immediately upon receiving a response.
    let initialSSC: SecureSequenceCounter
}
