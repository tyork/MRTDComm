import Foundation

struct PACEEncryptionService: EncryptionServicesProtocol {

    // TODO: implement
    func encrypt(keys: [UInt8], data: [UInt8]) throws -> [UInt8] {
        throw NSError(domain: NSCocoaErrorDomain, code: 0)
    }
    
    // TODO: implement
    func decrypt(keys: [UInt8], data: [UInt8]) throws -> [UInt8] {
        throw NSError(domain: NSCocoaErrorDomain, code: 0)
    }
    
    // TODO: implement
    func calculateMAC(keys: [UInt8], cryptogram: [UInt8]) throws -> [UInt8] {
        throw NSError(domain: NSCocoaErrorDomain, code: 0)
    }
    
    // TODO: implement
    var encryptionBlockSize: Int {
        return 64
    }
}
