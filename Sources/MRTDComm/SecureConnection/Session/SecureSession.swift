import NFCComm
import os.log

private let SecurityErrorRAPDUSw1Value: UInt8 = 0x69

final class SecureSession {
    private(set) var ssc: SecureSequenceCounter
    private(set) var keys: SecureSessionKeys
    private let logger: Logger?
    private let encryptor: SecureCommandEncryptor
    private let decryptor: SecureResponseDecryptor

    init(
        encryptor: SecureCommandEncryptor,
        decryptor: SecureResponseDecryptor,
        ssc: SecureSequenceCounter,
        keys: SecureSessionKeys,
        logger: Logger?
    ) {
        self.logger = logger
        self.encryptor = encryptor
        self.decryptor = decryptor
        self.ssc = ssc
        self.keys = keys
    }
    
    func encryptCommand(_ command: CommandAPDU) throws -> CommandAPDU {
        return try encryptor.encryptCommand(
            command,
            ssc: try incrementAndReturnSSC(),
            sessionKeys: keys
        )
    }

    func decryptResponse(_ response: ResponseAPDU) throws -> ResponseAPDU {
        guard response.sw1 != SecurityErrorRAPDUSw1Value else {
            logger?.trace("got security error response - dropping secure session")
            throw MRTDSecureConnectionError.secureSessionInvalid
        }
        
        guard let responseData = response.payload else {
            // An empty response is not a valid Secure Messaging object so should not proceed to decryption - the chip has likely terminated the session in response to an error.
            // We will need to restart the session in this case.
            logger?.trace("got empty secure response, not supported - dropping secure session")
            throw MRTDSecureConnectionError.missingSecureResponse
        }
        
        let decryptedData = try decryptor.decryptResponse(responseData, ssc: try incrementAndReturnSSC(), sessionKeys: keys)
        logger?.debug("decrypted data: \(decryptedData?.asHexString ?? "nil")")
        return .init(statusWord: response.statusWord, payload: decryptedData)
    }
    
    // Every time we use the SSC in sending a command or processing a response, it must be incremented.
    private func incrementAndReturnSSC() throws -> SecureSequenceCounter {
        logger?.trace("SSC prior to incrementing: \(self.ssc.asHexString)")
        let nextSSC = ssc + 1
        self.ssc = nextSSC
        logger?.debug("incremented SSC to: \(nextSSC.asHexString)")
        return nextSSC
    }
}
