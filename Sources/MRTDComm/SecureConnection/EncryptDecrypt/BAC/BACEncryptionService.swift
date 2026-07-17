import CommonCrypto // For 3DES used in Basic Access Control
import Foundation

enum BACEncryptionUtilityError: Error {
    case unableToPerformCryptoOp
}

/// Wraps CommonCrypto to offer some higher-level operations we need when implementing
/// Basic Access Control (BAC) for reading the chips in ePassports..
///
/// This struct offers functions to encrypt, decrypt, calculate a MAC for, and pad out input
/// data using the (outdated) algorithms mandated for BAC authentication between the
/// passport reader unit and the passport's eMRTD chip in ICAO 9303 part 11, relying on
/// algorithms defined in ISO 9797-1.
///
/// > As these algorithms (DES, 3DES) are not cryptographically secure by modern standards,
/// > we can't use CryptoKit to access them. We must rely on CommonCrypto, which means
/// > most of this code is interfacing Swift with the C-style calls to that library. We must also
/// > implement the MAC algorithm used as a top-level construct as CommonCrypto doesn't
/// > offer it as a top-level operation. Enthusiasts will note that this means we've rolled our
/// > own crypto to an extent, and nobody should be relying on this code to keep their
/// > secrets. No guarantee or warranty is implied or offered here!
struct BACEncryptionService: EncryptionServicesProtocol {
    
    var encryptionBlockSize: Int {
        kCCBlockSizeDES
    }
    
    func encrypt(keys: [UInt8], data: [UInt8]) throws -> [UInt8] {
        // Two key 3DES in CBC mode with zero IV (i.e. 0x00 00 00 00 00 00 00 00)
        // according to [ISO/IEC 11568-2] SHALL be used for computation of EIFD
        // and EIC. Padding for the input data MUST NOT be used when performing
        // the EXTERNAL AUTHENTICATE command.
        let iv = [UInt8](repeating: 0x0, count: 8)
        let output = try performCommonCryptoOp(kCCEncrypt, algo: kCCAlgorithm3DES, data: data, key: keys, iv: iv)
        return Array(output[0..<data.count])
    }
    
    func decrypt(keys: [UInt8], data: [UInt8]) throws -> [UInt8] {
        // Two key 3DES in CBC mode with zero IV (i.e. 0x00 00 00 00 00 00 00 00)
        // according to [ISO/IEC 11568-2] SHALL be used for computation of EIFD
        // and EIC. Padding for the input data MUST NOT be used when performing
        // the EXTERNAL AUTHENTICATE command.
        let iv = [UInt8](repeating: 0x0, count: 8)
        let output = try performCommonCryptoOp(kCCDecrypt, algo: kCCAlgorithm3DES, data: data, key: keys, iv: iv)
        return Array(output[0..<data.count])
    }
    
    func calculateMAC(keys: [UInt8], cryptogram: [UInt8]) throws -> [UInt8] {
        // The cryptographic checksums MIFD and MIC SHALL be calculated using
        // [ISO/IEC 9797-1] MAC algorithm 3 with block cipher DES, zero IV (8
        // bytes), and [ISO/IEC 9797-1] padding method 2. The MAC length MUST
        // be 8 bytes.
        let iv = [UInt8](repeating: 0x0, count: 8)
        
        // Triple 3DES requires three keys, in the 2-key variant used for BAC, the first and second are distinct and the third is a copy of the first.
        let firstDESKey = Array(keys[0..<kCCKeySizeDES])
        let secondDESKey = Array(keys[kCCKeySizeDES..<(2*kCCKeySizeDES)])

        // Padding method 2 - add a padding byte with MSb set, and pad out with zeroes to the block size (8 bytes, for DES)
        let paddedCryptogram = padToBlockSize(cryptogram)
        
        let encrypted = try performCommonCryptoOp(kCCEncrypt, algo: kCCAlgorithmDES, data: paddedCryptogram, key: firstDESKey, iv: iv)
        let encryptedLastBlock = Array(encrypted.suffix(kCCBlockSizeDES))
        let decryptedLastBlock = try performCommonCryptoOp(kCCDecrypt, algo: kCCAlgorithmDES, data: encryptedLastBlock, key: secondDESKey, iv: iv)
        let finalMAC = try performCommonCryptoOp(kCCEncrypt, algo: kCCAlgorithmDES, data: decryptedLastBlock, key: firstDESKey, iv: iv)
        
        assert(finalMAC.count == 8)
        return finalMAC
    }
    
    /// Values for op are any valid CCOperation value, those for algo are any valid CCAlgorithm value.
    private func performCommonCryptoOp(_ op: Int, algo: Int, data: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        
        var output = [UInt8](repeating: 0x0, count: data.count)
        
        var numBytesEncrypted = 0
        
        let status = key.withUnsafeBytes { keyPointer in
            
            data.withUnsafeBytes { dataPointer in
                
                output.withUnsafeMutableBytes { outputPointer in
                    
                    CCCrypt(
                        CCOperation(op),
                        CCAlgorithm(algo),
                        0,
                        keyPointer.baseAddress!,
                        keyPointer.count,
                        iv,
                        dataPointer.baseAddress!,
                        dataPointer.count,
                        outputPointer.baseAddress!,
                        outputPointer.count,
                        &numBytesEncrypted
                    )
                }
            }
        }

        guard status == kCCSuccess, numBytesEncrypted == data.count else {
            throw BACEncryptionUtilityError.unableToPerformCryptoOp
        }
        return output
    }
}
