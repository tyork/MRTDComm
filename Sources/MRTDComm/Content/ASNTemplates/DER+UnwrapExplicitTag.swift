import SwiftASN1

extension DER {

    static func unwrapExplicitTag<T: DERParseable>(
        _ node: ASN1Node,
        identifier: ASN1Identifier,
        builder: (ASN1Node) throws -> T
    ) throws -> T {
        return try builder(try unwrapExplicitTag(node, identifier: identifier))
    }
    
    static func unwrapExplicitTag<T: DERParseable>(
        _ nodes: inout ASN1NodeCollection.Iterator,
        identifier: ASN1Identifier,
        builder: (ASN1Node) throws -> T
    ) throws -> T {
        guard let node = nodes.next() else {
            throw ASN1Error.invalidASN1Object(reason: "No wrapped node with identifier \(identifier) found")
        }
        return try unwrapExplicitTag(node, identifier: identifier, builder: builder)
    }
    
    private static func unwrapExplicitTag(
        _ node: ASN1Node,
        identifier: ASN1Identifier
    ) throws -> ASN1Node {
        
        guard let wrappedNode = try unwrapSingleOptionalChildNode(node, identifier: identifier) else {
            throw ASN1Error.invalidASN1Object(reason: "No wrapped node with identifier \(identifier) found")
        }
        return wrappedNode
    }
    
    static func unwrapOptionalExplicitTag<T: DERParseable>(
        _ nodes: inout ASN1NodeCollection.Iterator,
        identifier: ASN1Identifier,
        builder: (ASN1Node) throws -> T
    ) throws -> T? {
        guard let node = nodes.next() else { return nil }
        return try unwrapOptionalExplicitTag(node, identifier: identifier, builder: builder)
    }
    
    static func unwrapOptionalExplicitTag<T: DERParseable>(
        _ node: ASN1Node,
        identifier: ASN1Identifier,
        builder: (ASN1Node) throws -> T
    ) throws -> T? {
        
        guard let wrappedNode = try unwrapSingleOptionalChildNode(node, identifier: identifier) else {
            return nil
        }
        return try builder(wrappedNode)
    }
    
    private static func unwrapSingleOptionalChildNode(
        _ root: ASN1Node,
        identifier: ASN1Identifier
    ) throws -> ASN1Node? {
        
        guard root.identifier == identifier else {
            throw ASN1Error.invalidASN1Object(reason: "Unexpected tag identifier")
        }
        
        guard case .constructed(let children) = root.content else {
            return nil
        }
        var nodes = children.makeIterator()
        guard let wrappedNode = nodes.next(), nodes.next() == nil else {
            return nil
        }
        return wrappedNode
    }
}
