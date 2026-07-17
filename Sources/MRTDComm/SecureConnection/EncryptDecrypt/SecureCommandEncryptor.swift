import Foundation
import CryptoTokenKit
import NFCComm
import os.log

private let SecureAPDUClass: UInt8 = 0x0C

struct SecureCommandEncryptor {
    
    private let encryptionService: EncryptionServicesProtocol
    private let serializer: CommandAPDUSerializer
    private let logger: Logger?
    
    init(encryptionService: EncryptionServicesProtocol, logger: Logger?) {
        self.encryptionService = encryptionService
        self.logger = logger
        serializer = .init()
    }
    
    func encryptCommand(_ command: CommandAPDU, ssc: SecureSequenceCounter, sessionKeys: SecureSessionKeys) throws -> CommandAPDU {
        
        logger?.debug("encrypting \(command)")
        let secureHeader = prepareSecureAPDUHeaderBytes(command)
        let do87 = try makeDataObject87(command.commandData, keys: sessionKeys)
        let do97 = try makeDataObject97(command.le, isExtended: command.requiresExtendedLength)
        let do8E = try makeDataObject8E(header: secureHeader, do87: do87, do97: do97, ssc: ssc, keys: sessionKeys)
        logger?.trace("encrypted structure [header][do87][do97][do8E]: [\(secureHeader.asHexString)][\(do87.asHexString)][\(do97.asHexString)][\(do8E.asHexString)]")
        
        return .init(
            cla: SecureAPDUClass,
            ins: command.ins,
            p1: command.p1,
            p2: command.p2,
            le: .maximumAvailable,
            commandData: Data(do87 + do97 + do8E)
        )
    }
    
    private func prepareSecureAPDUHeaderBytes(_ command: CommandAPDU) -> Data {
        let secureCommand = command.makingSecure()
        return Data(serializer.serializeHeaderOnly(secureCommand))
    }
    
    private func makeDataObject87(_ data: Data?, keys: SecureSessionKeys) throws -> Data {
        guard let data, !data.isEmpty else { return Data() }
        let padded = encryptionService.padToBlockSize(Array(data))
        let encrypted = try encryptionService.encrypt(keys: keys.encryptionKeys, data: padded)
        let do87 = TKBERTLVRecord(tag: 0x87, value: Data([0x01] + encrypted))
        return do87.data
    }
    
    private func makeDataObject97(_ le: CommandAPDU.ExpectedResponseLength, isExtended: Bool) throws -> Data {
        let bytes = try serializer.serializeMaxExpectedResponseLengthField(le, isExtended: isExtended)
        guard !bytes.isEmpty else { return Data() }
        return TKBERTLVRecord(tag: 0x97, value: Data(bytes)).data
    }

    private func makeDataObject8E(header: Data, do87: Data, do97: Data, ssc: SecureSequenceCounter, keys: SecureSessionKeys) throws -> Data {
        let paddedHeader = encryptionService.padToBlockSize(Array(header))
        logger?.trace("padded header: \(paddedHeader.asHexString)")
        let sscBytes = ssc.asNetworkOrderBytes
        logger?.trace("ssc as bytes: \(sscBytes.asHexString)")
        let body = do87 + do97
        logger?.trace("body = do87 + do97: \(body.asHexString)")
        let macInput = sscBytes + paddedHeader + body
        logger?.trace("input to mac(): \(macInput.asHexString)")
        let mac = try encryptionService.calculateMAC(keys: keys.macKeys, cryptogram: Array(macInput))
        logger?.trace("output from mac(): \(mac.asHexString)")
        let do8E = TKBERTLVRecord(tag: 0x8E, value: Data(mac))
        logger?.trace("do8E as asn1: \(do8E.data.asHexString)")
        return do8E.data
    }
}

private extension CommandAPDU {

    func makingSecure() -> Self {
        .init(cla: SecureAPDUClass, ins: ins, p1: p1, p2: p2, le: le, commandData: commandData)
    }
}
