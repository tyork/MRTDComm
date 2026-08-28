import Foundation
import NFCComm
import CryptoTokenKit

private let ElementaryFileExtendedSizeLowerLimit: UInt16 = 0x8000

extension CommandAPDU {

    public static func selectMasterFile() -> Self {
        .init(
            cla: 0x0,
            ins: 0xA4,
            p1: 0x0,
            p2: 0x0C,
            le: .empty,
            commandData: Data([0x3f, 0x0]) // ISO 7816-4, §6.11.3
        )
    }
    
    public static func selectApplicationDedicatedFile(_ aid: MRTDAppId) -> Self {
        .init(
            cla: 0x0,
            ins: 0xA4,
            p1: 0x04,
            p2: 0x0C,
            le: .empty,
            commandData: Data(aid)
        )
    }
    
    public static func selectElementaryFile(_ fileId: MRTDFileId) -> Self {
        .init(
            cla: 0x0,
            ins: 0xA4,
            p1: 0x02,
            p2: 0x0C,
            le: .empty,
            commandData: Data(fileId.asNetworkOrderBytes)
        )
    }

    public static func selectElementaryFileByShortId(_ shortIdentifier: MRTDShortFileId) -> Self {
        .init(
            cla: 0x0,
            ins: 0xA4,
            p1: 0x02,
            p2: 0x0C,
            le: .empty,
            commandData: Data([0x01, shortIdentifier])
        )
    }
    
    public static func readSelectedElementaryFile(offset: UInt16, maximumResponseBytes: UInt16) -> Self {
        if offset >= ElementaryFileExtendedSizeLowerLimit {
            let dataObject54 = TKBERTLVRecord(tag: 0x54, value: Data(offset.asNetworkOrderBytes))
            return .init(
                cla: 0x0,
                ins: 0xB1,
                p1: 0x0,
                p2: 0x0,
                le: .specificLength(Int(maximumResponseBytes)),
                commandData: dataObject54.data
            )
        } else {
            return .init(
                cla: 0x0,
                ins: 0xB0,
                p1: UInt8((offset >> 8) & 0xFF),
                p2: UInt8(offset & 0xFF),
                le: .specificLength(Int(maximumResponseBytes)),
                commandData: nil
            )
        }
    }

    public static func readElementaryFile(_ shortIdentifier: MRTDShortFileId, offset: UInt8, maximumResponseBytes: UInt16) -> Self {
        .init(
            cla: 0x0,
            ins: 0xB0,
            p1: 0x80 | shortIdentifier, // Set the high bit to indicate we're doing short ids
            p2: offset,
            le: .specificLength(Int(maximumResponseBytes)),
            commandData: nil
        )
    }

    public static func getChallenge() -> Self {
        .init(
            cla: 0x0,
            ins: 0x84,
            p1: 0x0,
            p2: 0x0,
            le: .specificLength(0x8),
            commandData: nil
        )
    }

    public static func externalAuthenticate(data: Data) -> Self {
        .init(
            cla: 0x0,
            ins: 0x82,
            p1: 0x0,
            p2: 0x0,
            le: .specificLength(data.count),
            commandData: data
        )
    }
    
    public static func generalAuthenticate(data: Data, expectedResponseLength: ExpectedResponseLength = .maximumAvailable, isLastOrSoleCommandInChain: Bool = false) -> Self {
        .init(
            cla: isLastOrSoleCommandInChain ? 0x0 : 0x10,
            ins: 0x86,
            p1: 0x0,
            p2: 0x0,
            le: expectedResponseLength,
            commandData: data
        )
    }
    
    static func manageSecurityEnvironmentSetAuthTemplate(algorithmOID: [UInt8], passwordSource: MRTDAccessPassword.Source) -> Self {
        let object80 = TKBERTLVRecord(tag: 0x80, value: Data(algorithmOID))
        
        let passwordSourceValue: UInt8 = switch passwordSource {
        case .mrz:
            0x01
        case .can:
            0x02
        }
        
        let object83 = TKBERTLVRecord(tag: 0x83, value: Data([passwordSourceValue]))
        return .init(
            cla: 0x0,
            ins: 0x22,
            p1: 0xC1,
            p2: 0xA4,
            le: .empty,
            commandData: object80.data + object83.data
        )
    }
}
