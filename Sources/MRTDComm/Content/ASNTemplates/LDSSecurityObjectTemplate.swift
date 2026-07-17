import Foundation
import SwiftASN1

struct LDSSecurityObjectTemplate: DERImplicitlyTaggable {
    
    struct LDSVersionInfoTemplate: DERImplicitlyTaggable {
        let ldsVersion: ASN1PrintableString
        let unicodeVersion: ASN1PrintableString
    }
        
    struct DataGroupHashValuesTemplate: DERImplicitlyTaggable {

        struct DataGroupHashTemplate: DERImplicitlyTaggable {
            let dataGroupNumber: Int
            let dataGroupHashValue: ASN1OctetString
        }

        let dataGroupHashValues: [DataGroupHashTemplate]
    }
    
    let version: Int
    let hashAlgorithm: AlgorithmIdentifierTemplate
    let dataGroupHashValues: DataGroupHashValuesTemplate
    let versionInfo: LDSVersionInfoTemplate?
}

extension LDSSecurityObjectTemplate {
    
    static var defaultIdentifier: ASN1Identifier {
        .sequence
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifier: ASN1Identifier) throws {
        self = try DER.sequence(rootNode, identifier: identifier) { nodes in
            let version = try Int(derEncoded: &nodes)
            let hashAlgo = try AlgorithmIdentifierTemplate(derEncoded: &nodes)
            let dataGroupHashValues = try DataGroupHashValuesTemplate(derEncoded: &nodes)
            let ldsVersionInfo = try LDSVersionInfoTemplate(derEncoded: &nodes)
            return .init(
                version: version,
                hashAlgorithm: hashAlgo,
                dataGroupHashValues: dataGroupHashValues,
                versionInfo: ldsVersionInfo
            )
        }
    }

    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        try coder.appendConstructedNode(identifier: identifier) { coder in
            try coder.serialize(version)
            try coder.serialize(hashAlgorithm)
        }
    }
}

extension LDSSecurityObjectTemplate.LDSVersionInfoTemplate {
    
    static var defaultIdentifier: ASN1Identifier {
        .sequence
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifier: ASN1Identifier) throws {
        self = try DER.sequence(rootNode, identifier: identifier) { nodes in
            let ldsVersion = try ASN1PrintableString(derEncoded: &nodes)
            let unicodeVersion = try ASN1PrintableString(derEncoded: &nodes)
            return .init(ldsVersion: ldsVersion, unicodeVersion: unicodeVersion)
        }
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        try coder.appendConstructedNode(identifier: identifier) { coder in
            try coder.serialize(ldsVersion)
            try coder.serialize(unicodeVersion)
        }
    }
}

extension LDSSecurityObjectTemplate.DataGroupHashValuesTemplate {
    
    static var defaultIdentifier: ASN1Identifier {
        .sequence
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifier: ASN1Identifier) throws {
        let hashes = try DER.sequence(of: DataGroupHashTemplate.self, identifier: identifier, rootNode: rootNode)
        self = .init(dataGroupHashValues: hashes)
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        try coder.appendConstructedNode(identifier: identifier) { coder in
            for hash in dataGroupHashValues {
                try coder.serialize(hash)
            }
        }
    }
}

extension LDSSecurityObjectTemplate.DataGroupHashValuesTemplate.DataGroupHashTemplate {
    
    static var defaultIdentifier: ASN1Identifier {
        .sequence
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifier: ASN1Identifier) throws {
        self = try DER.sequence(rootNode, identifier: identifier) { nodes in
            let dataGroupNumber = try Int(derEncoded: &nodes)
            let dataGroupHashValue = try ASN1OctetString(derEncoded: &nodes)
            return .init(dataGroupNumber: dataGroupNumber, dataGroupHashValue: dataGroupHashValue)
        }
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        try coder.appendConstructedNode(identifier: identifier) { coder in
            try coder.serialize(dataGroupNumber)
            try coder.serialize(dataGroupHashValue)
        }
    }
}
