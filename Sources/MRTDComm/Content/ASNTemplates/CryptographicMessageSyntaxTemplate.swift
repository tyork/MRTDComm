import SwiftASN1
internal import struct X509.SubjectKeyIdentifier
internal import struct X509.DistinguishedName
internal import struct X509.Certificate
import Security
import Foundation

struct CryptographicMessageSyntaxTemplate: DERImplicitlyTaggable {
    
    struct SignedData: DERImplicitlyTaggable {

        struct EncapsulatedContentInfo: DERImplicitlyTaggable {
            let eContentType: ASN1ObjectIdentifier
            let eContent: ASN1OctetString?
        }
        
        struct SignerInfo: DERImplicitlyTaggable {
                        
            enum SignerIdentifier: DERParseable & DERSerializable {
                case issuerAndSerialNumber(IssuerAndSerialNumber)
                case subjectKeyIdentifier(SubjectKeyIdentifier)
                
                struct IssuerAndSerialNumber: DERImplicitlyTaggable {
                    let issuer: DistinguishedName
                    let serialNumber: Certificate.SerialNumber
                }
            }
            
            struct Attribute: DERImplicitlyTaggable {
                let attrType: ASN1ObjectIdentifier
                let attrValues: [ASN1Any]
            }
            
            let version: Int
            let sid: SignerIdentifier
            let digestAlgorithm: AlgorithmIdentifierTemplate
            let signedAttrs: [Attribute]?
            let signatureAlgorithm: AlgorithmIdentifierTemplate
            let signature: ASN1OctetString
            let unsignedAttrs: [Attribute]?
        }
        
        struct CertificateWrapper: DERImplicitlyTaggable {
            let certificate: SecCertificate
        }
        
        let version: Int
        let digestAlgorithms: [AlgorithmIdentifierTemplate]
        let encapContentInfo: EncapsulatedContentInfo
        // As only the Certificate option in CertificateChoices is needed/used in ICAO 9303, we drop the rest:
        // `ExtendedCertificate`, `v1AttrCert` are obsolete
        // `v2AttrCert`, `other` are not used in 9303. and we choose not to model them.
        let certificates: [CertificateWrapper]?
        // We don't bother with revocation lists, ICAO have their own mechanism for this that doesn't require storing anything on the chip.
        let signerInfos: [SignerInfo]
    }
    
    let signedData: SignedData?
}

extension CryptographicMessageSyntaxTemplate {
    
    static var defaultIdentifier: ASN1Identifier {
        .sequence
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifier: ASN1Identifier) throws {
        
        self = try DER.sequence(rootNode, identifier: identifier) { nodes in
            let oid = try ASN1ObjectIdentifier(derEncoded: &nodes)
            guard oid.oidComponents == [0x01,0x02,0x348,0x1BB8D,0x01,0x07,0x02] else {
                throw ASN1Error.invalidASN1Object(reason: "Only SignedData is supported by \(#file), Data/DigestedData/EncryptedData are not supported.")
            }
            let signedData: SignedData? = try DER.unwrapOptionalExplicitTag(&nodes, identifier: .init(tagWithNumber: 0, tagClass: .contextSpecific)) { node in
                try .init(derEncoded: node)
            }
            return .init(signedData: signedData)
        }
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        
    }
}

extension CryptographicMessageSyntaxTemplate.SignedData {
    
    static var defaultIdentifier: ASN1Identifier {
        .sequence
    }
    
    init(derEncoded node: ASN1Node, withIdentifier identifier: ASN1Identifier) throws {
        self = try DER.sequence(node, identifier: identifier) { nodes in
            let version = try Int(derEncoded: &nodes)
            let digestAlgos = try DER.set(of: AlgorithmIdentifierTemplate.self, identifier: .set, nodes: &nodes)
            let contentInfo = try EncapsulatedContentInfo(derEncoded: &nodes)

            let certTag = ASN1Identifier(tagWithNumber: 0x0, tagClass: .contextSpecific)

            let certificates = try DER.optionalImplicitlyTagged(&nodes, tagNumber: certTag.tagNumber, tagClass: certTag.tagClass) { certNode in
                try DER.set(of: CertificateWrapper.self, identifier: certTag, rootNode: certNode)
            }

            // Skip revocation lists for now
            _ = DER.optionalImplicitlyTagged(&nodes, tagNumber: 0x1, tagClass: .contextSpecific) { _ in }

            let signerInfos = try DER.set(of: SignerInfo.self, identifier: .set, nodes: &nodes)
            return .init(
                version: version,
                digestAlgorithms: digestAlgos,
                encapContentInfo: contentInfo,
                certificates: certificates,
                signerInfos: signerInfos
            )
        }
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {

    }
    
}

extension CryptographicMessageSyntaxTemplate.SignedData.EncapsulatedContentInfo {
    
    static var defaultIdentifier: ASN1Identifier {
        .sequence
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifier: ASN1Identifier) throws {
        self = try DER.sequence(rootNode, identifier: identifier) { nodes in
            let oid = try ASN1ObjectIdentifier(derEncoded: &nodes)
            let content = try DER.unwrapOptionalExplicitTag(&nodes, identifier: .init(tagWithNumber: 0, tagClass: .contextSpecific)) { node in
                try ASN1OctetString(derEncoded: node, withIdentifier: node.identifier)
            }
            return .init(eContentType: oid, eContent: content)
        }
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        
    }
}

extension CryptographicMessageSyntaxTemplate.SignedData.SignerInfo {
    
    static var defaultIdentifier: ASN1Identifier {
        .sequence
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifier: ASN1Identifier) throws {
        
        self = try DER.sequence(rootNode, identifier: identifier) { nodes in
            
            let version = try Int(derEncoded: &nodes)
            let signerId = try SignerIdentifier(derEncoded: &nodes)
            let digestAlgo = try AlgorithmIdentifierTemplate(derEncoded: &nodes)

            let signedAttributeTag = ASN1Identifier(tagWithNumber: 0x0, tagClass: .contextSpecific)
            let signedAttrs: [Attribute]? = try DER.optionalImplicitlyTagged(&nodes, tagNumber: signedAttributeTag.tagNumber, tagClass: signedAttributeTag.tagClass) { attrNode in
                try DER.set(of: Attribute.self, identifier: signedAttributeTag, rootNode: attrNode)
            }

            let signatureAlgorithm = try AlgorithmIdentifierTemplate(derEncoded: &nodes)
            
            let signature = try ASN1OctetString(derEncoded: &nodes)
            
            let unsignedAttrs: [Attribute]? = try DER.optionalExplicitlyTagged(&nodes, tagNumber: 0x1, tagClass: .contextSpecific) { attrNode in
                try DER.set(of: Attribute.self, identifier: .set, rootNode: attrNode)
            }

            return .init(
                version: version,
                sid: signerId,
                digestAlgorithm: digestAlgo,
                signedAttrs: signedAttrs,
                signatureAlgorithm: signatureAlgorithm,
                signature: signature,
                unsignedAttrs: unsignedAttrs
            )
        }
        
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        
    }
}

extension CryptographicMessageSyntaxTemplate.SignedData.SignerInfo.SignerIdentifier {
    
    init(derEncoded node: ASN1Node) throws {
        
        let keyIdentifierTag = ASN1Identifier(tagWithNumber: 0x0, tagClass: .contextSpecific)
        
        if node.identifier == keyIdentifierTag {
            let data: ASN1OctetString = try DER.unwrapExplicitTag(node, identifier: keyIdentifierTag) { node in
                try ASN1OctetString(derEncoded: node)
            }
            self = .subjectKeyIdentifier(SubjectKeyIdentifier(keyIdentifier: data.bytes))
        } else {
            self = .issuerAndSerialNumber(try IssuerAndSerialNumber(derEncoded: node))
        }
    }
    
    func serialize(into coder: inout DER.Serializer) throws {
        
    }
}

extension CryptographicMessageSyntaxTemplate.SignedData.SignerInfo.SignerIdentifier.IssuerAndSerialNumber {
    
    static var defaultIdentifier: ASN1Identifier {
        .sequence
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifier: ASN1Identifier) throws {
        
        self = try DER.sequence(rootNode, identifier: identifier) { nodes in
            guard let nameNode = nodes.next(), let serialNumberNode = nodes.next() else {
                throw ASN1Error.invalidASN1Object(reason: "Missing properties")
            }
            return .init(
                issuer: try DistinguishedName(derEncoded: nameNode),
                serialNumber: Certificate.SerialNumber(try Int(derEncoded: serialNumberNode))
            )
        }
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        
    }
}

extension CryptographicMessageSyntaxTemplate.SignedData.SignerInfo.Attribute {
    
    static var defaultIdentifier: ASN1Identifier {
        .sequence
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifier: ASN1Identifier) throws {
        self = try DER.sequence(rootNode, identifier: identifier) { nodes in
            let oid = try ASN1ObjectIdentifier(derEncoded: &nodes)
            let values = try DER.sequence(of: ASN1Any.self, identifier: .set, nodes: &nodes)
            return .init(attrType: oid, attrValues: values)
        }
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        
    }
}

extension CryptographicMessageSyntaxTemplate.SignedData.CertificateWrapper {
    
    static var defaultIdentifier: ASN1Identifier {
        .set
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifier: ASN1Identifier) throws {
        guard let cert = SecCertificateCreateWithData(nil, Data(Array(rootNode.encodedBytes)) as CFData) else {
            throw ASN1Error.invalidASN1Object(reason: "Unparsable cert")
        }
        self.certificate = cert
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        
    }
}
