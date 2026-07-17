import CryptoKit
import Foundation

struct BACDESKeyUtility {

    func deriveEncryptionKeyFromKeySeed(_ k_seed: [UInt8]) -> [UInt8] {
        let c_enc: [UInt8] = [0x0, 0x0, 0x0, 0x1]
        return deriveDESKeyFromKeySeed(k_seed: k_seed, c_enc: c_enc)
    }
    
    func deriveMACKeyFromKeySeed(_ k_seed: [UInt8]) -> [UInt8] {
        let c_enc: [UInt8] = [0x0, 0x0, 0x0, 0x2]
        return deriveDESKeyFromKeySeed(k_seed: k_seed, c_enc: c_enc)
    }
    
    private func deriveDESKeyFromKeySeed(k_seed: [UInt8], c_enc: [UInt8]) -> [UInt8] {
        let d = k_seed + c_enc
        let d_sha1 = Insecure.SHA1.hash(data: Data(d))
        
        let k_a = adjustDESKeyParityBits(Array(d_sha1.prefix(8)))
        let k_b = adjustDESKeyParityBits(Array(d_sha1.dropFirst(8).prefix(8)))
        // In the 3DES variant used by BAC, k = k_a || k_b || k_a
        return k_a + k_b + k_a
    }
    
    private func adjustDESKeyParityBits(_ key: [UInt8]) -> [UInt8] {
        // Although DES implementations don't care about correct parity bits any more,
        // all the ICAO 9303 material is written with examples assuming parity bits
        // are correct. So, we give in and correct them here.
        return key.map { byte in
            (byte & 0xFE) | (UInt8((byte & 0xFE).nonzeroBitCount & 0x01) ^ 0x01)
        }
    }
}
