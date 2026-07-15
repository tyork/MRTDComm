import Foundation

extension Data {

    /// Represent the bytes in this data object as a string of two digit hexadecimal values.
    ///
    /// For example, Data([0, 1, 2, 0xf]) becomes "0001020F".
    /// > Intended for use mostly as a debugging aid
    public var asHexString: String {
        map(\.hexRepresentation).joined()
    }

    /// Accept a hex string representation of a series of bytes and turn it into a Data instance.
    /// - Parameter hexString: A series of two digit hex numbers. Case insensitive.
    ///
    /// > Strings containing characters that cannot represent a hex digit will result in the initialisation returning nil.
    public init?(withHexString hexString: String) {
        var hexDigits = [Int]()
        for character in hexString {
            guard let digitValue = character.hexDigitValue else {
                return nil
            }
            hexDigits.append(digitValue)
        }
        let bytes: [UInt8] = stride(from: 0, to: hexDigits.endIndex, by: 2).map { index in
            UInt8((hexDigits[index] & 0xF) << 4) | UInt8(hexDigits[index+1] & 0xF)
        }
        self.init(bytes)
    }
}
