protocol EncryptionServicesProtocol {
    func encrypt(keys: [UInt8], data: [UInt8]) throws -> [UInt8]
    func decrypt(keys: [UInt8], data: [UInt8]) throws -> [UInt8]
    func calculateMAC(keys: [UInt8], cryptogram: [UInt8]) throws -> [UInt8]
    var encryptionBlockSize: Int { get }
}

extension EncryptionServicesProtocol {
    
    func padToBlockSize(_ data: [UInt8]) -> [UInt8] {
        let dataWithPaddingByte = data + [0x80]
        let excessOverPaddingBoundary = dataWithPaddingByte.count % encryptionBlockSize
        guard excessOverPaddingBoundary != 0 else { return dataWithPaddingByte }
        let remainingToPad = encryptionBlockSize - excessOverPaddingBoundary
        return dataWithPaddingByte + [UInt8](repeating: 0x0, count: remainingToPad)
    }
    
    func trimPadding(_ data: [UInt8]) -> [UInt8] {
        guard let paddingIndex = data.lastIndex(of: 0x80) else {
            return data
        }
        return Array(data[0..<paddingIndex])
    }
}
