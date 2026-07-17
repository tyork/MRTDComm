import Foundation
import SwiftASN1

public enum CardAccessFileError: Error {
    case missingPaceInfo
    case unknownPaceProtocol
    case unknownPaceAlgorithmType
    case unknownPaceAlgorithmMode
}

extension CardAccessFile {
    
    public static func extract(_ data: Data) throws -> CardAccessFile {
        return try CardAccessFile(asn1EncodedData: data)
    }
}

extension CardAccessFile {
    
    init(asn1Template template: CardAccessFileTemplate) throws {
        
        guard let paceInfo = template.securityInfos.first(where: { securityInfo in
            securityInfo.protocol.hasPrefix(ASNOID.id_pace)
        }), let optionalData = paceInfo.optionalData else {
            throw CardAccessFileError.missingPaceInfo
        }
        
        let algorithm = try PaceInfo.Algorithm(paceInfo.protocol)
        let version = try UInt8(asn1Any: paceInfo.requiredData)
        let parameterId = try UInt8(asn1Any: optionalData)
        self.init(
            paceInfo: .init(
                algorithm: algorithm,
                version: Int(version),
                parameterId: Int(parameterId)
            )
        )
    }
}

private extension PaceInfo.Algorithm {
    
    init(_ algoOID: ASN1ObjectIdentifier) throws {
        
        guard ASNOID.validPACEProtocols.contains(algoOID.oidComponents) else {
            throw CardAccessFileError.unknownPaceProtocol
        }
        
        self.init(
            type: try AlgoType(algoOID),
            mapping: algoOID.hasPrefix(ASNOID.id_pace_dh_im) || algoOID.hasPrefix(ASNOID.id_pace_ecdh_im) ? .integrated : .generic,
            exchangeBasis: algoOID.hasPrefix(ASNOID.id_pace_dh_gm) || algoOID.hasPrefix(ASNOID.id_pace_dh_im) ? .integer : .ellipticCurve
        )
    }
}

private extension PaceInfo.Algorithm.AlgoType {
    
    init(_ algoOID: ASN1ObjectIdentifier) throws {
        self = switch try algoOID.suffix(1) {
        case [0x1]:
            .threeDES_CBC
        case [0x2]:
            .AES_CMAC(.small)
        case [0x3]:
            .AES_CMAC(.medium)
        case [0x4]:
            .AES_CMAC(.large)
        default:
            throw CardAccessFileError.unknownPaceAlgorithmType
        }
    }
}
