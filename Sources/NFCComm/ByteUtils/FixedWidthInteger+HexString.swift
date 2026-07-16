extension FixedWidthInteger {

    /// Represent this integer as a two-digit hex value with A-F uppercase, with bytes in network order (largest first).
    ///
    /// For example, this method will return `0201` when called on a base ten value of 513 represented by a
    /// UInt16.
    public var asHexString: String {
        asNetworkOrderBytes.map(\.hexRepresentation).joined(separator: "")
    }
}

extension UInt8 {

    /// Represent this byte as a two-digit hex value with A-F uppercase.
    ///
    /// For example, this method will return `0F` when called on a base ten value of 15,
    /// or `F0` when called on 240.
    var hexRepresentation: String {
        String(format: "%02hhX", self)
    }
}
