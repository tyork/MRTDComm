import Foundation

public enum CommandAPDUSerializerError: Error {
    /// Command APDU can support a command data field of up to 65,535 bytes; anything longer will throw this error
    case commandDataTooLong
}

public struct CommandAPDUSerializer {

    public init() {}

    public func serialize(_ apdu: CommandAPDU) throws -> Data {
        let header = serializeHeaderOnly(apdu)
        let lcBytes = try serializeLengthField(apdu.commandData?.count ?? 0, requiresExtendedLength: apdu.requiresExtendedLength)
        let leBytes = try serializeMaxExpectedResponseLengthField(apdu.le, isExtended: apdu.requiresExtendedLength)
        return Data(header + lcBytes) + (apdu.commandData ?? Data()) + Data(leBytes)
    }
    
    public func serializeHeaderOnly(_ apdu: CommandAPDU) -> [UInt8] {
        return [apdu.cla, apdu.ins, apdu.p1, apdu.p2]
    }

    public func serializeMaxExpectedResponseLengthField(_ le: CommandAPDU.ExpectedResponseLength, isExtended: Bool) throws -> [UInt8] {
        return switch le {
        case .maximumAvailable:
            isExtended ? [0x0, 0x0] : [0x0]
        case .specificLength(let length):
            try serializeLengthField(Int(length), requiresExtendedLength: isExtended)
        }
    }

    private func serializeLengthField(_ length: Int, requiresExtendedLength: Bool) throws -> [UInt8] {
        return switch (length, requiresExtendedLength) {
        case (0, _):
            []
        case (0x01...0xFF, false):
            [UInt8(length)]
        case (0x0001...0xFFFF, true):
            [0x0] + UInt16(length).asNetworkOrderBytes
        default:
            throw CommandAPDUSerializerError.commandDataTooLong
        }
    }
}

extension CommandAPDU {
    
    public var serializedRepresentation: Data? {
        try? CommandAPDUSerializer().serialize(self)
    }
}
