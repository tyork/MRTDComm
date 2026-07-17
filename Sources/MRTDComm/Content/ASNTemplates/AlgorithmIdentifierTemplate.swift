import SwiftASN1

struct AlgorithmIdentifierTemplate: DERImplicitlyTaggable {
    let algorithm: ASN1ObjectIdentifier
    let parameters: ASN1Any?
}

extension AlgorithmIdentifierTemplate {
    
    static var defaultIdentifier: ASN1Identifier {
        .sequence
    }
    
    init(derEncoded rootNode: ASN1Node, withIdentifier identifier: ASN1Identifier) throws {
        self = try DER.sequence(rootNode, identifier: identifier) { nodes in
            let algorithm = try ASN1ObjectIdentifier(derEncoded: &nodes)
            let parameters: ASN1Any? = nodes.next().map(ASN1Any.init(derEncoded:))
            return .init(algorithm: algorithm, parameters: parameters)
        }
    }
    
    func serialize(into coder: inout DER.Serializer, withIdentifier identifier: ASN1Identifier) throws {
        try coder.appendConstructedNode(identifier: identifier) { coder in
            try coder.serialize(algorithm)
            if let parameters {
                try coder.serialize(parameters)
            }
        }
    }
}
