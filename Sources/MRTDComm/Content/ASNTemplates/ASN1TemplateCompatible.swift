import SwiftASN1
import Foundation

protocol ASN1TemplateCompatible {
    associatedtype S: DERParseable
    init(asn1Template: S) throws
}

extension ASN1TemplateCompatible {
    
    public init(asn1EncodedData data: Data) throws {
        let asn = try DER.parse(data.map(\.self))
        let completedTemplate = try S(derEncoded: asn)
        try self.init(asn1Template: completedTemplate)
    }
}
