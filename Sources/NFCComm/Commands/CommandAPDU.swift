import Foundation

/// Represents an APDU without dragging in CoreNFC
public struct CommandAPDU: Sendable, Equatable {
    
    public enum ExpectedResponseLength: Equatable, Sendable {
        case specificLength(Int)
        case maximumAvailable

        public static let empty: Self = .specificLength(0)
    }
    
    public let cla: UInt8
    public let ins: UInt8
    public let p1: UInt8
    public let p2: UInt8
    public let le: ExpectedResponseLength
    public let commandData: Data?
    
    public init(cla: UInt8, ins: UInt8, p1: UInt8, p2: UInt8, le: ExpectedResponseLength, commandData: Data?) {
        self.cla = cla
        self.ins = ins
        self.p1 = p1
        self.p2 = p2
        self.le = le
        self.commandData = commandData
    }

    /// True if the APDU's expected response length or the command data element it contains are longer than 256 bytes.
    public var requiresExtendedLength: Bool {
        if case let .specificLength(expectedLength) = le, expectedLength > 0xFF {
            return true
        }
        return (commandData?.count ?? 0) > 0xFF
    }
}

extension CommandAPDU: CustomStringConvertible {

    public var description: String {
        return "cla: 0x\(cla.asHexString) ins: 0x\(ins.asHexString) p1: 0x\(p1.asHexString) p2: 0x\(p2.asHexString) lc: \(commandData?.count, default: "0") commandData: \(commandData?.asHexString, default: "nil") le: \(le)"
    }
}
