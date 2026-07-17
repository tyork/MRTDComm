import Foundation

extension Array<UInt8> {

    public init?(withHexString hexString: String) {
        let hexDigits = hexString.compactMap(\.hexDigitValue)
        guard (hexDigits.count & 1) == 0 else {
            return nil
        }
        self = stride(from: 0, to: hexDigits.endIndex, by: 2).map { index in
            UInt8((hexDigits[index] & 0xF) << 4) | UInt8(hexDigits[index+1] & 0xF)
        }
    }

    /// Represents the integers in this array as a string of hex digits (uppercased).
    ///
    /// As an example, `[16, 32, 24, 15].asHexString` will return `1020180F`.
    public var asHexString: String {
        map(\.hexRepresentation).joined()
    }
}
