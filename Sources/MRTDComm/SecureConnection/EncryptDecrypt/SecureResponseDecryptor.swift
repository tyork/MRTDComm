import Foundation
import CryptoTokenKit
import os.log

/// Error conditions that can be seen when decrypting a secure response APDU.
enum SecureResponseDecryptorError: Error {
    /// RAPDU does not appear to contain secure objects encoded in BER TLV format.
    case unexpectedResponseContent
    /// The response is missing data object 8E, carrying the MAC required for a secure RAPDU.
    case missingChecksum
    /// The response is missing data object 99, carrying the status word required for a secure RAPDU.
    case missingStatusWord
    /// The MAC from data object 8E does not match that computed by the client app from the resposne content.
    case incorrectChecksum
}

/// Decrypts a secure RAPDU.
struct SecureResponseDecryptor {
    
    private let encryptionService: EncryptionServicesProtocol
    private let logger: Logger?
    
    init(encryptionService: EncryptionServicesProtocol, logger: Logger?) {
        self.encryptionService = encryptionService
        self.logger = logger
    }

    func decryptResponse(_ data: Data, ssc: SecureSequenceCounter, sessionKeys: SecureSessionKeys) throws -> Data? {
        // Verify RAPDU CC by computing MAC of concatenation DO‘87’ and DO‘99’:
        logger?.debug("decrypting RAPDU: \(data.asHexString)")
        
        guard let records = TKBERTLVRecord.sequenceOfRecords(from: data) else {
            throw SecureResponseDecryptorError.unexpectedResponseContent
        }
        
        guard let do8EValue = records.first(where: { $0.tag == 0x8E })?.value else {
            throw SecureResponseDecryptorError.missingChecksum
        }
        
        guard let do99Data = records.first(where: { $0.tag == 0x99 })?.data else {
            throw SecureResponseDecryptorError.missingStatusWord
        }
        
        let do87 = records.first(where: { $0.tag == 0x87 })
        
        let sscBytes = ssc.asNetworkOrderBytes
        logger?.trace("SSC bytes: \(sscBytes.asHexString)")
        let K = sscBytes + Array(do87?.data ?? Data()) + Array(do99Data)
        logger?.trace("K: \(K.asHexString)")
        let KMac = try encryptionService.calculateMAC(keys: sessionKeys.macKeys, cryptogram: K)
        logger?.trace("MAC(K): \(KMac.asHexString)")
        guard Data(KMac) == do8EValue else {
            logger?.trace("Calculated MAC of K does not match value from DO8E, message is inauthentic and/or is not intact")
            throw SecureResponseDecryptorError.incorrectChecksum
        }
        logger?.trace("Calculated MAC of K equals value from DO8E, message is authentic and intact")

        guard let do87Value = do87?.value.dropFirst(1) else {
            logger?.trace("Completed decryption successfully - empty response data")
            return nil
        }
        
        let decryptedBytesWithPadding = try encryptionService.decrypt(keys: sessionKeys.encryptionKeys, data: Array(do87Value))
        let decryptedBytes = encryptionService.trimPadding(decryptedBytesWithPadding)
        logger?.trace("Completed decryption successfully: \(decryptedBytes.asHexString)")
        return Data(decryptedBytes)
    }
}
