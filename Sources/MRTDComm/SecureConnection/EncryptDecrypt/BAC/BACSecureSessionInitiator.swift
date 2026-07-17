import CryptoKit
import Foundation
import NFCComm

enum BACAuthenticationOpError: Error {
    case seedTooShort
    case invalidChallengeData
    case invalidResponseData
    case unexpectedAuthenticateResponseLength
    case challengeResponseIsNotAuthentic
    case challengeResponseDoesNotMatch
}

private let ExchangedNonceSizeInBytes = 8
private let ExchangedKeySizeInBytes = 16
private let ExchangedMACSizeInBytes = 8

/// Implements Basic Access Control Authentication as defined in ICAO 9303 part 11 §4.3.
///
/// To use BAC you must inject a way to talk to the eMRTD and a source of random bytes,
/// as BAC authentication requires the terminal/reader to come up with some random
/// numbers to secure the session.
///
/// > BAC is one of the older ways to secure communication between the eMRTD and its
/// > readers, and has been superceded by PACE. All new eMRTDs will need to support
/// > PACE from 2027 on, and BAC will be deprecated from 2028 on. Older passports that
/// > rely on BAC only will be valid until they expire, so presumably BAC can be dropped
/// > after 2037. BAC relies on older cryptographic algorithms and you should not rely on
/// > it for securing anything, especially not outside the context of ICAO eMRTDs.
/// > If you can use PACE you should prefer to do so.
struct BACSecureSessionInitiator: SecureSessionInitiator {
    
    private let connection: ISO7816TagConnectionProtocol
    private let randomBytesSource: RandomBytesSource
    private let keyUtility: BACDESKeyUtility
    private let encryptionService: BACEncryptionService
    private let password: [UInt8]
    
    init(connection: ISO7816TagConnectionProtocol, encryptionService: BACEncryptionService, randomBytesSource: RandomBytesSource, password: [UInt8]) {
        keyUtility = .init()
        self.connection = connection
        self.randomBytesSource = randomBytesSource
        self.encryptionService = encryptionService
        self.password = password
    }
    
    func startSecureSession() async throws -> SecureSessionParameters {
        let documentBasicAccessKeys = try getDocumentAccessKeys(mrzInformation: password)
        return try await getSessionParameters(documentKeys: documentBasicAccessKeys)
    }
    
    private func getDocumentAccessKeys(mrzInformation: [UInt8]) throws -> SecureSessionKeys {
        let k_seed = try calculateKeySeedFromMRZ(mrzInformation)
        let k_enc = keyUtility.deriveEncryptionKeyFromKeySeed(k_seed)
        let k_mac = keyUtility.deriveMACKeyFromKeySeed(k_seed)
        return .init(encryptionKeys: k_enc, macKeys: k_mac)
    }
    
    private func calculateKeySeedFromMRZ(_ mrzInformation: [UInt8]) throws -> [UInt8] {
        let h_sha1 = Insecure.SHA1.hash(data: Data(mrzInformation))
        let k_seed = Array(h_sha1.prefix(ExchangedKeySizeInBytes))
        guard k_seed.count == ExchangedKeySizeInBytes else {
            throw BACAuthenticationOpError.seedTooShort
        }
        return k_seed
    }
    
    private func getSessionParameters(documentKeys: SecureSessionKeys) async throws -> SecureSessionParameters {
        // The IFD requests a challenge RND.IC by sending the GET CHALLENGE command.
        // The IC generates and responds with a random number, RND.IC.
        guard let rnd_ic = try await connection.sendCommandAndGetResponseData(.getChallenge()).payload?.map({ $0 }), rnd_ic.count == ExchangedNonceSizeInBytes else {
            throw BACAuthenticationOpError.invalidChallengeData
        }
        
        let (secret, ssc) = try await agreeSharedSecret(rnd_ic: rnd_ic, documentKeys: documentKeys)
        let ks_enc = keyUtility.deriveEncryptionKeyFromKeySeed(secret)
        let ks_mac = keyUtility.deriveMACKeyFromKeySeed(secret)
        return .init(keys: .init(encryptionKeys: ks_enc, macKeys: ks_mac), initialSSC: ssc)
    }
    
    private func agreeSharedSecret(rnd_ic: [UInt8], documentKeys: SecureSessionKeys) async throws -> ([UInt8], UInt64) {
        assert(rnd_ic.count == ExchangedNonceSizeInBytes)
        
        // a) generate a nonce RND.IFD and keying material K.IFD.
        let rnd_ifd = randomBytesSource.getRandomBytes(ExchangedNonceSizeInBytes)
        let k_ifd = randomBytesSource.getRandomBytes(ExchangedKeySizeInBytes)
        let (e_ic, m_ic) = try await getAuthenticationKeysFromChip(rnd_ifd: rnd_ifd, k_ifd: k_ifd, rnd_ic: rnd_ic, documentKeys: documentKeys)

        // Validate the chip's keys
        // a) check the checksum, MIC, of the cryptogram EIC.
        let expected_m_ic = try encryptionService.calculateMAC(keys: documentKeys.macKeys, cryptogram: e_ic)
        guard expected_m_ic == m_ic else {
            throw BACAuthenticationOpError.challengeResponseIsNotAuthentic
        }
        // b) decrypt the cryptogram EIC. After decryption we should have RND.IC || RND.IFD || K.IC
        let r = try encryptionService.decrypt(keys: documentKeys.encryptionKeys, data: e_ic)
        guard r.count == 2*ExchangedNonceSizeInBytes + ExchangedKeySizeInBytes else {
            throw BACAuthenticationOpError.unexpectedAuthenticateResponseLength
        }
        // c) extract RND.IFD from R and check if IC returned the correct value.
        let rnd_ic_response = Array(r[0..<ExchangedNonceSizeInBytes])
        let rnd_ifd_response = Array(r[ExchangedNonceSizeInBytes..<(2*ExchangedNonceSizeInBytes)])
        guard rnd_ic_response == rnd_ic, rnd_ifd_response == rnd_ifd else {
            throw BACAuthenticationOpError.challengeResponseDoesNotMatch
        }
        // All is well - now derive the shared secret and the initial send sequence counter value
        let k_ic = Array(r.suffix(ExchangedKeySizeInBytes))
        assert(k_ic.count == ExchangedKeySizeInBytes)
        let secret = zip(k_ic, k_ifd).map(^)
        let initialSSC = makeInitialSSC(rnd_ic: rnd_ic, rnd_ifd: rnd_ifd)
        return (secret, initialSSC)
    }
    
    private func getAuthenticationKeysFromChip(rnd_ifd: [UInt8], k_ifd: [UInt8], rnd_ic: [UInt8], documentKeys: SecureSessionKeys) async throws -> ([UInt8], [UInt8]) {
        
        assert(rnd_ifd.count == ExchangedNonceSizeInBytes)
        assert(k_ifd.count == ExchangedKeySizeInBytes)
        assert(rnd_ic.count == ExchangedNonceSizeInBytes)

        // generate the concatenation S = RND.IFD || RND.IC || K.IFD.
        let s: [UInt8] = rnd_ifd + rnd_ic + k_ifd
        // compute the cryptogram E.IFD = E(K.Enc, S).
        let e_ifd = try encryptionService.encrypt(keys: documentKeys.encryptionKeys, data: s)
        // compute the checksum M.IFD = MAC(K.MAC, E.IFD).
        let m_ifd = try encryptionService.calculateMAC(keys: documentKeys.macKeys, cryptogram: e_ifd)

        // send E.IFD and M.IFD to the chip; we expect E.IC and M.IC back.
        let extAuthData = Data(e_ifd + m_ifd)
        let authResponse = try await connection.sendCommandAndGetResponseData(.externalAuthenticate(data: extAuthData))
        guard let icResponse = authResponse.payload, icResponse.count == extAuthData.count else {
            throw BACAuthenticationOpError.invalidResponseData
        }
        let e_ic = Array(icResponse[0..<e_ifd.count])
        let m_ic = Array(icResponse[e_ifd.count..<(m_ifd.count + e_ifd.count)])
        return (e_ic, m_ic)
    }
    
    private func makeInitialSSC(rnd_ic: [UInt8], rnd_ifd: [UInt8]) -> UInt64 {
        let bytes = Array(rnd_ic[4...7] + rnd_ifd[4...7])
        return bytes.withUnsafeBytes { pointer in
            let value = pointer.load(as: UInt64.self)
            return UInt64(bigEndian: value)
        }
    }
}
