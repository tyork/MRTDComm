import Foundation
import os.log

/// A basic Swift 6 concurrency-compatible async wrapper around NFC tag communication for ISO-7816 conformant tags.
public actor ISO7816TagConnection: ISO7816TagConnectionProtocol {
    
    public var isDisconnected: Bool {
        get async {
            connection.connectionState == .disconnected
        }
    }

    private let connection: InternalISO7816TagConnection
    private let logger: Logger?
    
    public init(logger: Logger?) {
        connection = .init(logger: logger)
        self.logger = logger
    }
    
    /// Send an APDU to an NFC tag and return the corresponding response APDU.
    ///
    /// > If no ISO-7816 tag is currently connected, this method will suspend until becomes connected and returns a response.
    /// > This method does not retry sending the command in case of a failure.
    nonisolated
    public func sendCommandAndGetResponseData(_ command: CommandAPDU) async throws -> ResponseAPDU {
        return try await connectAndSendCommand(command)
    }
    
    public func disconnect() async throws {
        return try await withCheckedThrowingContinuation { continuation in
            connection.disconnect { errorOrNil in
                if let error = errorOrNil {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }
    
    private func connectAndSendCommand(_ command: CommandAPDU) async throws -> ResponseAPDU {
        if connection.connectionState == .disconnected {
            logger?.trace("connecting to tag...")
            try await connect()
            logger?.debug("...connected successfully")
        }
        logger?.trace("sending command APDU:\n\(command)")
        let response = try await sendCommand(command)
        logger?.trace("received response APDU:\n\(response)")
        return response
    }

    private func connect() async throws {
        return try await withCheckedThrowingContinuation { continuation in
            connection.connect { errorOrNil in
                if let error = errorOrNil {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }
    
    private func sendCommand(_ command: CommandAPDU) async throws -> ResponseAPDU {
        return try await withCheckedThrowingContinuation { continuation in
            connection.sendCommand(command) { result in
                continuation.resume(with: result)
            }
        }
    }
}
