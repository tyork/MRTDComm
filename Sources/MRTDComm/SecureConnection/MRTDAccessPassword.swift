/// The password required to initiate a secure connection with an eMRTD.
public struct MRTDAccessPassword {

    /// Indicates whether the password came from the MRZ, or from the CAN on the travel document.
    public enum Source {
        case mrz
        case can
    }
    
    public let source: Source
    public let content: [UInt8]
    
    public init(source: Source, content: [UInt8]) {
        self.source = source
        self.content = content
    }
}
