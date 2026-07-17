import Foundation
import NFCComm
import os.log

public final class MRTDSecureConnection: MRTDSecureConnectionProtocol {
    
    private let connection: ISO7816TagConnectionProtocol
    private let sessionFactory: SecureSessionFactory
    private let logger: Logger?
    private var session: SecureSession?
    
    private var hasSecureSession: Bool {
        session != nil
    }

    public
    convenience init(password: MRTDAccessPassword, connection: ISO7816TagConnectionProtocol, logger: Logger?) {
        let sessionFactory = SecureSessionFactory(
            password: password,
            connection: connection,
            logger: logger,
            randomBytesSource: PlatformRandomBytesSource()
        )
        self.init(sessionFactory: sessionFactory, connection: connection, logger: logger)
    }

    init(sessionFactory: SecureSessionFactory, connection: ISO7816TagConnectionProtocol, logger: Logger?) {
        self.sessionFactory = sessionFactory
        self.connection = connection
        self.logger = logger
        session = nil
    }

    public func sendAndReceiveSecurely(command: CommandAPDU) async throws -> ResponseAPDU {

        try await refreshSecureSession()
        guard let session else {
            // To reach this we have or have just started an active session, so unlikely to ever see this.
            throw MRTDSecureConnectionError.noSecureSession
        }

        let secureCommand = try session.encryptCommand(command)
        let encryptedResponse = try await connection.sendCommandAndGetResponseData(secureCommand)
        do {
            return try session.decryptResponse(encryptedResponse)
        } catch {
            logger?.trace("caught decryption error - dropping secure session")
            resetSecureSession()
            throw error
        }
    }
    
    public func disconnect() async throws {
        resetSecureSession()
        try await connection.disconnect()
    }
    
    // MARK: - Session control
    
    private func refreshSecureSession() async throws {
        let isDisconnected = await connection.isDisconnected
        if hasSecureSession && isDisconnected {
            resetSecureSession()
        }

        if !hasSecureSession {
            try await startSecureSession()
        }
    }
    
    private func startSecureSession() async throws {
        session = try await sessionFactory.makeSession()
    }
    
    private func resetSecureSession() {
        session = nil
    }
}
