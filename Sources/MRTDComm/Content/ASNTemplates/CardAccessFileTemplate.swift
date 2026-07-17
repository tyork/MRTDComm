import Foundation
import SwiftASN1

/**
SecurityInfos ::= SET OF SecurityInfo
SecurityInfo ::= SEQUENCE {
protocol OBJECT IDENTIFIER,
requiredData ANY DEFINED BY protocol,
optionalData ANY DEFINED BY protocol OPTIONAL
}
*/
struct CardAccessFileTemplate: DERImplicitlyTaggable {
    
    struct SecurityInfoTemplate: DERImplicitlyTaggable {
        let `protocol`: ASN1ObjectIdentifier
        let requiredData: ASN1Any
        let optionalData: ASN1Any?
        
        init(protocol: ASN1ObjectIdentifier, requiredData: ASN1Any, optionalData: ASN1Any?) {
            self.protocol = `protocol`
            self.requiredData = requiredData
            self.optionalData = optionalData
        }
    }
    
    let securityInfos: [SecurityInfoTemplate]
    
    init(securityInfos: [SecurityInfoTemplate]) {
        self.securityInfos = securityInfos
    }
}

extension CardAccessFileTemplate {
    
    static var defaultIdentifier: ASN1Identifier {
        .set
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifer: ASN1Identifier) throws {
        let securityInfos = try DER.set(of: SecurityInfoTemplate.self, identifier: identifer, rootNode: rootNode)
        self.init(securityInfos: securityInfos)
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        try coder.appendConstructedNode(identifier: identifier) { coder in
            for info in securityInfos {
                try coder.serialize(info)
            }
        }
    }
}

extension CardAccessFileTemplate.SecurityInfoTemplate {
    
    static var defaultIdentifier: ASN1Identifier {
        .sequence
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifer: ASN1Identifier) throws {
        self = try DER.sequence(rootNode, identifier: identifer) { nodes in
            let `protocol` = try ASN1ObjectIdentifier(derEncoded: &nodes)
            let requiredData = try ASN1Any(derEncoded: &nodes)
            let optionalData: ASN1Any? = try ASN1Any(derEncoded: &nodes)
            
            return .init(protocol: `protocol`, requiredData: requiredData, optionalData: optionalData)
        }
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        try coder.appendConstructedNode(identifier: identifier) { coder in
            try coder.serialize(`protocol`)
            try coder.serialize(requiredData)
            if let optionalData {
                try coder.serialize(optionalData)
            }
        }
    }
}
