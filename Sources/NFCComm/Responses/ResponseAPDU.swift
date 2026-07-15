import Foundation

/// An ISO-7816 response APDU.
public struct ResponseAPDU: Equatable, Sendable, CustomStringConvertible {
    public let sw1: UInt8
    public let sw2: UInt8
    public let payload: Data?
    
    public init(sw1: UInt8, sw2: UInt8, payload: Data?) {
        self.sw1 = sw1
        self.sw2 = sw2
        self.payload = payload
    }
    
    public init(statusWord: UInt16, payload: Data?) {
        sw1 = UInt8(statusWord >> 8)
        sw2 = UInt8(statusWord & 0xFF)
        self.payload = payload
    }

    public var statusWord: UInt16 {
        (UInt16(sw1) << 8) | UInt16(sw2)
    }

    public var status: ResponseAPDUStatus {
        .init(sw1: sw1, sw2: sw2)
    }

    public var isSuccess: Bool {
        return switch status {
        case .success:
            true
        case .warning, .error:
            false
        }
    }

    public var description: String {
        "sw1: 0x\(sw1.asHexString) sw2: 0x\(sw2.asHexString) data: \(payload?.asHexString, default: "nil")"
    }
}
