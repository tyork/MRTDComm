import Foundation

public enum CommandAPDUSerializerError: Error {
    /// Command APDU can support a command data field of up to 65,535 bytes; anything longer will throw this error
    case commandDataTooLong
}

public struct CommandAPDUSerializer {
    
    public func serialize(_ apdu: CommandAPDU) throws -> Data {
        let header = serializeHeaderOnly(apdu)
        let lcBytes = try serializeContentLengthField(apdu.commandData?.count ?? 0, isExtended: apdu.isExtended)
        let leBytes = serializeMaxExpectedResponseLengthField(apdu.le, isExtended: apdu.isExtended)
        return Data(header + lcBytes) + (apdu.commandData ?? Data()) + Data(leBytes)
    }
    
    func serializeHeaderOnly(_ apdu: CommandAPDU) -> [UInt8] {
        return [apdu.cla, apdu.ins, apdu.p1, apdu.p2]
    }
    
    func serializeContentLengthField(_ lc: Int, isExtended: Bool) throws -> [UInt8] {
        
        guard (0...0xFFFF).contains(lc) else {
            throw CommandAPDUSerializerError.commandDataTooLong
        }
        return if lc == 0 {
            []
        } else if lc <= 0xFF && !isExtended {
            [UInt8(lc)]
        } else {
            [0x0] + UInt16(lc).asNetworkOrderBytes
        }
    }
    
    func serializeMaxExpectedResponseLengthField(_ le: CommandAPDU.ExpectedResponseLength, isExtended: Bool) -> [UInt8] {
        
        return switch (le, isExtended) {
        case (.empty, _):
            []
        case (.maximumAvailable, false):
            [0x0]
        case (.maximumAvailable, true):
            [0x0, 0x0]
        case (.nonEmpty(let length), false):
            [UInt8(length)]
        case (.nonEmpty(let length), true):
            [0x0, UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
        }
    }
}

extension CommandAPDU {
    
    public var serializedRepresentation: Data? {
        try? CommandAPDUSerializer().serialize(self)
    }
}
