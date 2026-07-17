import Foundation
import NFCComm
import os.log

public final class MRTDSecureConnection: MRTDSecureConnectionProtocol {
    
    private let connection: ISO7816TagConnectionProtocol
    private let contextFactory: SecureConnectionContextFactory
    private let logger: Logger?
    private var context: SecureConnectionContext?
    
    private var hasSecureSession: Bool {
        context != nil
    }

    public
    convenience init(password: MRTDAccessPassword, connection: ISO7816TagConnectionProtocol, logger: Logger?) {
        let contextFactory = SecureConnectionContextFactory(
            password: password,
            connection: connection,
            logger: logger,
            randomBytesSource: PlatformRandomBytesSource()
        )
        self.init(contextFactory: contextFactory, connection: connection, logger: logger)
    }

    init(contextFactory: SecureConnectionContextFactory, connection: ISO7816TagConnectionProtocol, logger: Logger?) {
        self.contextFactory = contextFactory
        self.connection = connection
        self.logger = logger
        context = nil
    }

    public func sendAndReceiveSecurely(command: CommandAPDU) async throws -> ResponseAPDU {

        try await refreshSecureSession()
        guard let context else {
            // To reach this we have or have started an active session which gives us a context, so unlikely to ever see this.
            throw MRTDSecureConnectionError.noSecureSession
        }

        let secureCommand = try context.encryptCommand(command)
        let encryptedResponse = try await connection.sendCommandAndGetResponseData(secureCommand)
        do {
            return try context.decryptResponse(encryptedResponse)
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
        context = try await contextFactory.makeContext()
    }
    
    private func resetSecureSession() {
        context = nil
    }
}
