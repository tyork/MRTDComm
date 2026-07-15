import Foundation

extension FixedWidthInteger {

    /// Returns an array of byte values making up this integer, in big endian (AKA network) order.
    ///
    /// An example  would be `UInt16(513)` which returns `[2, 1]`
    public var asNetworkOrderBytes: [UInt8] {
        var be = bigEndian
        let bytes: [UInt8] = withUnsafeBytes(of: &be) { pointer in
            Array(pointer)
        }
        return bytes
    }
}
