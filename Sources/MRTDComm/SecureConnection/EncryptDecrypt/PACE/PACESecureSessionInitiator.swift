import Foundation
import NFCComm
import CryptoKit
import CryptoTokenKit
import SwiftASN1
import os.log

enum PACESessionInitiationError: Error {
    case unableToSetMutualAuthTemplate
    case unableToRetrieveEncryptedNonce
    case generic
    case unsupportedAlgorithmDomainParameters
    case unsupportedMapping
    case unsupportedAlgorithmOrMapping
    case unableToExchangeKeys
}

//The following steps SHALL be performed by the inspection system and the eMRTD chip using a chain of
//GENERAL AUTHENTICATE commands as specified in Section 4.4.4.2:
//
//1) The eMRTD chip randomly and uniformly chooses a nonce s, encrypts the nonce to z = E(Kπ,s), where
//Kπ = KDFπ (π) is derived from the shared password π, and sends the ciphertext z to the inspection
//system.
//
//2) The inspection system recovers the plaintext s = D(Kπ,z) with the help of the shared password π.
//
//3) Both the eMRTD chip and the inspection system perform the following steps:
//  a) They exchange additional data required for the mapping of the nonce:
//    i) for the generic mapping, the eMRTD chip and the inspection system exchange ephemeral key public keys.
//    ii) for the integrated mapping, the inspection system sends an additional nonce to the eMRTD chip.
//  b) They compute the ephemeral domain parameters D = Map(DIC,s,…) as described in Section 4.4.3.3.
//  c) They perform an anonymous Diffie-Hellman key agreement (cf. Section 9.6) based on the
//     ephemeral domain parameters and generate the shared secret
//     K = KA(SKDH,IC, PKDH,IFD,D) = KA(SKDH,IFD, PKDH,IC,D).
//  d) During Diffie-Hellman key agreement, the IC and the inspection system SHOULD check that the two
//     public keys PKDH,IC and PKDH,IFD differ.
//  e) They derive session keys KSMAC = KDFMAC(K) and KSEnc = KDFEnc(K) as described in Section 9.7.1.
//  f) They exchange and verify the authentication token TIFD = MAC(KSMAC,PKDH,IC) and
//     TIC = MAC(KSMAC,PKDH,IFD) as described in Section 4.4.3.4.
//
//4) Conditionally, the eMRTD chip computes Chip Authentication Data CAIC, encrypts them AIC = E(KSEnc,
//CAIC) and sends them to the terminal (cf. Section 4.4.3.5.1). The terminal decrypts AIC and verifies the
//authenticity of the chip using the recovered Chip Authentication Data CAIC (cf. Section 4.4.3.5.2).


/// Initiates a secure session with an eMRTD chip using PACE over an insecure connection.
///
/// PACE is an ICAO-specified protocol which can be found in ICAO 9303 pt 11.
struct PACESecureSessionInitiator: SecureSessionInitiator {
    
    private let connection: ISO7816TagConnectionProtocol
    private let randomBytesSource: RandomBytesSource
    private let encryptionService: PACEEncryptionService
    private let paceInfo: PaceInfo
    private let password: MRTDAccessPassword
    private let logger: Logger?
 
    init(connection: ISO7816TagConnectionProtocol, encryptionService: PACEEncryptionService, randomBytesSource: RandomBytesSource, password: MRTDAccessPassword, paceInfo: PaceInfo, logger: Logger?) {
        self.connection = connection
        self.encryptionService = encryptionService
        self.randomBytesSource = randomBytesSource
        self.password = password
        self.paceInfo = paceInfo
        self.logger = logger
    }
    
    func startSecureSession() async throws -> SecureSessionParameters {
        
        // PACE session initiation - see ICAO 9303 pt 11, §4.4.1 for the protocol description and Appendix G for examples.
        // Variable names chosen to match the spec.
        guard paceInfo.parameterId.isSupported, paceInfo.algorithm.exchangeBasis == .ellipticCurve, paceInfo.algorithm.mapping == .generic else {
            throw PACESessionInitiationError.unsupportedAlgorithmOrMapping
        }

        // Prerequisite - transfer the shared password to the eMRTD chip. If this is successful, the chip
        // be expecting a PACE authentication sequence using the shared password.
        try await setMutualAuthTemplate()

        // 1. Obtain the encrypted nonce z from the eMRTD chip
        let z = try await retrieveEncryptedNonceFromIC()

        // 2. Decrypt nonce to plaintext s
        let s = try decryptNonceFromIC(z)

        // 3.a - exchange additional data, ephemeral public keys
        let keyPair = try getEphemeralKeyPair()
        let publicKeyAsBytes = keyPair.publicKeyAsRawBytes
        let chipPublicKeyAsBytes = try await sendTerminalPublicKeyAndGetChipPublicKey(publicKeyAsBytes)

        // 3.a.ii (integrated mapping only)
        // TODO: implement additional exchange
        
        //  b) They compute the ephemeral domain parameters D = Map(DIC,s,…) as described in Section 4.4.3.3.
        let H = keyPair.sharedSecretFromKeyAgreement(with: )

        //  c) They perform an anonymous Diffie-Hellman key agreement (cf. Section 9.6) based on the
        //     ephemeral domain parameters and generate the shared secret
        //     K = KA(SKDH,IC, PKDH,IFD,D) = KA(SKDH,IFD, PKDH,IC,D).
        //  d) During Diffie-Hellman key agreement, the IC and the inspection system SHOULD check that the two
        //     public keys PKDH,IC and PKDH,IFD differ.
        //  e) They derive session keys KSMAC = KDFMAC(K) and KSEnc = KDFEnc(K) as described in Section 9.7.1.
        //  f) They exchange and verify the authentication token TIFD = MAC(KSMAC,PKDH,IC) and
        //     TIC = MAC(KSMAC,PKDH,IFD) as described in Section 4.4.3.4.

        // 4. Perform key agreement
        
        // 5. Mutual auth
        
        throw PACESessionInitiationError.generic
        
        return .init(keys: .init(encryptionKeys: [], macKeys: []), initialSSC: 0)
    }

    /// Tell the eMRTD chip to configure its security environment for PACE using the password and PACEInfo
    /// that this object was initialised with.
    private func setMutualAuthTemplate() async throws {
        do {
            logger?.trace("Manage security environment: set mutual auth template")
            let oid = try ASN1ObjectIdentifier(elements: paceInfo.algorithm.oid)
            var serializer = DER.Serializer()
            try serializer.serialize(oid)
            // Drop the tag and length fields
            let oidBytes = Array(serializer.serializedBytes.dropFirst(2))
            try await connection.sendCommand(.manageSecurityEnvironmentSetAuthTemplate(algorithmOID: oidBytes, passwordSource: password.source))
        } catch {
            throw PACESessionInitiationError.unableToSetMutualAuthTemplate
        }
    }
    
    private func retrieveEncryptedNonceFromIC() async throws -> Data {
        logger?.trace("Retrieving nonce from IC")
        let responseAPDU = try await connection.sendCommandAndGetResponseData(.retrieveEncryptedNonceForPACE())
        guard responseAPDU.isSuccess, let payload = responseAPDU.payload else {
            throw PACESessionInitiationError.unableToRetrieveEncryptedNonce
        }
        guard let wrapperTag = TKBERTLVRecord.sequenceOfRecords(from: payload)?.first(where: { $0.tag == 0x7C }) else {
            throw PACESessionInitiationError.unableToRetrieveEncryptedNonce
        }
        guard let baseTag = TKBERTLVRecord(from: wrapperTag.value) else {
            throw PACESessionInitiationError.unableToRetrieveEncryptedNonce
        }
        return baseTag.value
    }

    private func decryptNonceFromIC(_ value: Data) throws -> Data {

    }

    private func getEphemeralKeyPair() throws -> any HPKEDiffieHellmanPrivateKey & WithExchangeablePublicKey {
        return switch paceInfo.algorithm.mapping {
        case .generic:
            // i) for the generic mapping, the eMRTD chip and the inspection system exchange ephemeral key public keys.
            switch paceInfo.parameterId {
            case .nistP256:
                P256.KeyAgreement.PrivateKey()
            case .nistP384:
                P384.KeyAgreement.PrivateKey()
            case .nistP521:
                P521.KeyAgreement.PrivateKey()
            case .unsupported(let int):
                throw PACESessionInitiationError.unsupportedAlgorithmDomainParameters
            }

        case .integrated:
            // ii) for the integrated mapping, the inspection system sends an additional nonce to the eMRTD chip.
            throw PACESessionInitiationError.unsupportedMapping
        }
    }

    private func sendTerminalPublicKeyAndGetChipPublicKey(_ publicKey: Data) async throws -> Data {
        let keyLength = UInt8(publicKey.count)
        let commandData = Data([0x7C, keyLength + 3, 0x81, keyLength + 1, 0x04]) + publicKey
        let response = try await connection.sendCommandAndGetResponseData(.generalAuthenticate(data: commandData))
        guard response.isSuccess, var responseData = response.payload, responseData.count == keyLength + 3 else {
            throw PACESessionInitiationError.unableToExchangeKeys
        }
        guard
            responseData.popFirst() == 0x7C,
            responseData.popFirst() == keyLength + 3,
            responseData.popFirst() == 0x82,
            responseData.popFirst() == keyLength + 1,
            responseData.popFirst() == 0x04,
            responseData != publicKey
        else {
            throw PACESessionInitiationError.unableToExchangeKeys
        }
        return responseData
    }

    private func deriveKey() -> Data {
        let kdf = 0
        let pi = switch password.source {
        case .can:
            password.content
        case .mrz:
            Insecure.SHA1.hash(data: password.content).map(\.self)
        }
        return Data()
    }
}

extension PaceInfo.Algorithm {
    
    var oid: [UInt] {
        let exchangeAndMappingByte: UInt = switch (exchangeBasis, mapping) {
        case (.integer, .generic):
            0x01
        case (.ellipticCurve, .generic):
            0x02
        case (.integer, .integrated):
            0x03
        case (.ellipticCurve, .integrated):
            0x04
        }
        let typeAndModeByte: UInt = switch type {
        case .threeDES_CBC:
            0x01
        case .AES_CMAC(.small):
            0x02
        case .AES_CMAC(.medium):
            0x03
        case .AES_CMAC(.large):
            0x04
        }
        return ASNOID.id_pace + [exchangeAndMappingByte, typeAndModeByte]
    }
}

extension CommandAPDU {

    static func retrieveEncryptedNonceForPACE() -> Self {
        .init(
            cla: 0x10, // command chaining
            ins: 0x86,
            p1: 0x0,
            p2: 0x0,
            le: .maximumAvailable,
            commandData: Data([0x7C, 0x0])
        )
    }
}

private extension PaceInfo.StandardDomainParameters {

    var isSupported: Bool {
        return switch self {
        case .nistP256, .nistP384, .nistP521:
            true
        case .unsupported:
            false
        }
    }
}

private protocol WithExchangeablePublicKey {
    var publicKeyAsRawBytes: Data { get }
}

extension P256.KeyAgreement.PrivateKey: WithExchangeablePublicKey {
    var publicKeyAsRawBytes: Data {
        rawRepresentation
    }
}

extension P384.KeyAgreement.PrivateKey: WithExchangeablePublicKey {
    var publicKeyAsRawBytes: Data {
        rawRepresentation
    }
}

extension P521.KeyAgreement.PrivateKey: WithExchangeablePublicKey {
    var publicKeyAsRawBytes: Data {
        rawRepresentation
    }
}
