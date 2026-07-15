import Foundation

extension Array<UInt8> {

    /// Represents the integers in this array as a string of hex digits (uppercased).
    ///
    /// As an example, `[16, 32, 24, 15].asHexString` will return `1020180F`.
    public var asHexString: String {
        map(\.hexRepresentation).joined()
    }
}
