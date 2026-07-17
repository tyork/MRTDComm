extension ASNOID {
    ///
    static let nist_hash_algo: [UInt] = [0x2, 0x10, 0x348, 0x1, 0x65, 0x3, 0x4, 0x2]
    
    ///
    static let nist_hash_algo_sha256: [UInt] = nist_hash_algo + [0x1]
}
