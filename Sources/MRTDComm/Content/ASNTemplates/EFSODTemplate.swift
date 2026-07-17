import SwiftASN1

struct EFSODTemplate: DERParseable & DERSerializable {
    
    let contentInfo: LDSSecurityObjectTemplate
    
    init(contentInfo: LDSSecurityObjectTemplate) {
        self.contentInfo = contentInfo
    }
}

extension EFSODTemplate {
    
    private static var wrapperTagIdentifier: ASN1Identifier {
        .init(tagWithNumber: 0x17, tagClass: .application)
    }
    
    init(derEncoded node: SwiftASN1.ASN1Node) throws {
        
        // An ICAO specified wrapper around a CMS / RFC 5652 object
        let cms: CryptographicMessageSyntaxTemplate = try DER.unwrapExplicitTag(node, identifier: Self.wrapperTagIdentifier) { node in
            try CryptographicMessageSyntaxTemplate(derEncoded: node)
        }
        guard cms.signedData?.encapContentInfo.eContentType.oidComponents == [0x2, 0x17, 0x88, 0x1, 0x1, 0x1],
              let contentInfoBytes = cms.signedData?.encapContentInfo.eContent else {
            throw ASN1Error.invalidASN1Object(reason: "Unexpected object type in CMS")
        }
        let wrappedContent = try DER.parse(Array(contentInfoBytes.bytes))
        
        let contentInfo = try LDSSecurityObjectTemplate(derEncoded: wrappedContent)
        self.init(contentInfo: contentInfo)
    }
    
    func serialize(into coder: inout SwiftASN1.DER.Serializer) throws {
        try coder.appendConstructedNode(identifier: Self.wrapperTagIdentifier) { coder in
            try coder.serialize(contentInfo)
        }
    }
}
