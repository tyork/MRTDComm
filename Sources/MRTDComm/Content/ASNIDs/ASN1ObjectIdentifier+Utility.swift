import SwiftASN1

extension ASN1ObjectIdentifier {
    
    func hasPrefix(_ prefix: [UInt]) -> Bool {
        guard oidComponents.count >= prefix.count else { return false }
        return zip(oidComponents, prefix).allSatisfy { $0.0 == $0.1 }
    }
    
    func hasSuffix(_ suffix: [UInt]) -> Bool {
        guard oidComponents.count >= suffix.count else { return false }
        return zip(oidComponents.suffix(suffix.count), suffix).allSatisfy { $0.0 == $0.1 }
    }
    
    func suffix(_ length: Int) throws -> [UInt] {
        guard oidComponents.count >= length else {
            struct InvalidSuffixLength: Error {}
            throw InvalidSuffixLength()
        }
        return oidComponents.suffix(length)
    }
}
