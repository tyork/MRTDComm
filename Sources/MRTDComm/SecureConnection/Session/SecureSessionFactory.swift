import NFCComm
import os.log

struct SecureSessionFactory {

    private let password: MRTDAccessPassword
    private let connection: ISO7816TagConnectionProtocol
    private let logger: Logger?
    private let randomBytesSource: RandomBytesSource

    init(password: MRTDAccessPassword, connection: ISO7816TagConnectionProtocol, logger: Logger?, randomBytesSource: RandomBytesSource) {
        self.password = password
        self.connection = connection
        self.randomBytesSource = randomBytesSource
        self.logger = logger
    }

    func makeSession() async throws -> SecureSession {

        let (encryptionService, initiator) = try await makeServicesAndInitiator()
        let sessionParameters = try await initiator.startSecureSession()
        return .init(
            encryptor: .init(encryptionService: encryptionService, logger: logger),
            decryptor: .init(encryptionService: encryptionService, logger: logger),
            ssc: sessionParameters.initialSSC,
            keys: sessionParameters.keys,
            logger: logger
        )
    }

    private func makeServicesAndInitiator() async throws -> (EncryptionServicesProtocol, SecureSessionInitiator) {
        if let paceInfo = try await extractPaceParameters() {
            return makePACEServicesAndInitiator(paceInfo: paceInfo)
        } else {
            return try makeBACServicesAndInitiator()
        }
    }

    private func makePACEServicesAndInitiator(paceInfo: PaceInfo) -> (EncryptionServicesProtocol, SecureSessionInitiator) {
        let encryptionService = PACEEncryptionService()
        let initiator = PACESecureSessionInitiator(
            connection: connection,
            encryptionService: encryptionService,
            randomBytesSource: randomBytesSource,
            password: password,
            paceInfo: paceInfo,
            logger: logger
        )
        return (encryptionService, initiator)
    }

    private func makeBACServicesAndInitiator() throws -> (EncryptionServicesProtocol, SecureSessionInitiator) {
        guard password.source == .mrz else {
            // BAC can only be used with MRZ
            throw MRTDSecureConnectionError.unsupportedPasswordType
        }

        let encryptionService = BACEncryptionService()
        let initiator = BACSecureSessionInitiator(
            connection: connection,
            encryptionService: encryptionService,
            randomBytesSource: randomBytesSource,
            password: password.content
        )
        return (encryptionService, initiator)
    }

    private func extractPaceParameters() async throws -> PaceInfo? {

        logger?.debug("extracting PACE parameters (if available)")

        // query IC for supported auth methods
        try await connection.sendCommand(.selectMasterFile())
        logger?.trace("selected master file")
        let response = try await connection.sendCommandAndGetResponseData(.selectElementaryFileByShortId(MRTDAppsAndFiles.MasterFile.efCardAccess))
        switch response.status {
        case .success:
            logger?.trace("selected EF.CardAccess")
            break
        case .error(.fileOrAppNotFound):
            logger?.trace("EF.CardAccess does not exist")
            return nil
        case .error(let error):
            logger?.trace("failed to access EF.CardAccess due to error: \(error)")
            throw error
        case .warning(let warning):
            logger?.trace("failed to access EF.CardAccess due to warning: \(warning)")
            throw warning
        }
        let data = try await connection.readAllDataAvailableWithCommandFactory { offset in
            .readSelectedElementaryFile(offset: offset, maximumResponseBytes: 0xA0)
        }
        logger?.trace("read Card access file")
        return try CardAccessFile.extract(data).paceInfo
    }
}
