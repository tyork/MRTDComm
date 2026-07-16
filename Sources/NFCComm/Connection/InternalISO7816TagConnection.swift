import Foundation
import CoreNFC
import os.log

/// Represents our connection to a single NFC tag internally to the NFCComm package, using a completion-based interface.
///
/// NFCComm's interface surface with CoreNFC (and Objective-C via NSObject) is contained in this class.
/// > Library users should use ``ISO7816TagConnection`` rather than using this class directly.
final class InternalISO7816TagConnection: NSObject, NFCTagReaderSessionDelegate {
    
    /// Describes the current connection state for class users.
    enum ConnectionState {
        /// The connection is not scanning for tags and no tag is connected.
        /// You cannot send commands in this state.
        case disconnected
        /// The connection is looking for a tag to connect to.
        /// You cannot send commands in this state.
        case connecting
        /// A tag is connected and you can use the connection to send commands.
        case connected
        /// The connection is disconnecting from the current tag.
        /// You cannot send commands in this state.
        case disconnecting
    }

    private typealias ConnectionReadyCompletion = (Error?) -> Void
    
    private typealias DisconnectionCompletion = (ISO7816TagConnectionError?) -> Void
    
    /// Retains all active connection state - not exposed outside this class.
    private enum State {
        case disconnected
        case connecting(NFCTagReaderSession, ConnectionReadyCompletion)
        case connected(NFCISO7816Tag)
        case disconnecting(NFCTagReaderSession, DisconnectionCompletion)
        
        var session: NFCTagReaderSession? {
            return switch self {
            case .disconnected:
                nil
            case .connecting(let session, _), .disconnecting(let session, _):
                session
            case .connected(let tag):
                tag.session as? NFCTagReaderSession
            }
        }
    }
    
    /// The state of the NFC connection for class users.
    ///
    /// > Class users should inspect this before issuing a command, and
    /// > can only send commands when the state is `connected`.
    var connectionState: ConnectionState {
        return switch state {
        case .disconnected:
            .disconnected
        case .connecting:
            .connecting
        case .connected:
            .connected
        case .disconnecting:
            .disconnecting
        }
    }
    
    private var state: State = .disconnected {
        didSet {
            let newValue = state
            logger?.trace("nfc connection state change: \(String(describing: oldValue)) -> \(String(describing: newValue))")
        }
    }
    
    private let logger: Logger?
    
    init(logger: Logger?) {
        self.logger = logger
    }
    
    /// Start a new connection attempt, calling the `completion` closure when the attempt finishes.
    ///
    /// It's an error to call this in any other state than `disconnected`.
    func connect(_ completion: @escaping (Error?) -> Void) {
        guard connectionState == .disconnected else {
            completion(ISO7816TagConnectionError.notDisconnected)
            return
        }
                
        guard NFCTagReaderSession.readingAvailable else {
            completion(ISO7816TagConnectionError.nfcNotAvailable)
            return
        }
        guard let session = NFCTagReaderSession(pollingOption: [.iso14443], delegate: self) else {
            completion(ISO7816TagConnectionError.cannotStartSession)
            return
        }
        state = .connecting(session, completion)
        session.begin()
    }
    
    /// Disconnect from the connected tag.
    /// - Parameter completion: Called when disconnection is complete.
    ///
    /// It's an error to call this when in the `disconnecting` state. If called in
    /// the connecting state, then the connection completion will be called with
    /// the error `ISO7816TagConnectionError.cancelled`.
    func disconnect(_ completion: @escaping (ISO7816TagConnectionError?) -> Void) {
        switch state {
        case .disconnected:
            completion(nil)
        case let .connecting(session, connectionCompletion):
            connectionCompletion(ISO7816TagConnectionError.cancelled)
            state = .disconnecting(session, completion)
            session.invalidate()
        case .connected(let tag):
            guard let session = tag.session as? NFCTagReaderSession else {
                completion(ISO7816TagConnectionError.internalError)
                return
            }
            state = .disconnecting(session, completion)
            session.invalidate()
        case .disconnecting:
            completion(ISO7816TagConnectionError.disconnectionInProgress)
        }
    }
    
    /// Send a command to the connected tag.
    /// - Parameters:
    ///   - command: The APDU to send.
    ///   - completion: Called with the response APDU if one was received, or an error otherwise.
    /// > Calling this method in any state other than `connected` will result in an immediate error.
    func sendCommand(_ command: CommandAPDU, completion: @escaping @Sendable (Result<ResponseAPDU, Error>) -> Void) {
        guard case .connected(let tag) = state else {
            completion(.failure(ISO7816TagConnectionError.notConnected))
            return
        }
        
        guard let serializedCommand = try? CommandAPDUSerializer().serialize(command),
              let apdu = NFCISO7816APDU(data: serializedCommand) else {
            completion(.failure(ISO7816TagConnectionError.invalidCommand))
            return
        }
        
        tag.sendCommand(apdu: apdu) { result in
            completion(result.map {
                ResponseAPDU(
                    sw1: $0.statusWord1,
                    sw2: $0.statusWord2,
                    payload: $0.payload
                )
            })
        }
    }
}

extension InternalISO7816TagConnection {
    
    func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {
        logger?.trace("NFCTagReaderSessionDelegate.\(#function)")
    }
    
    func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: any Error) {
        logger?.trace("NFCTagReaderSessionDelegate.\(#function)")
        switch state {
        case .disconnected:
            break
        case let .connecting(_, completion):
            state = .disconnected
            completion(error)
        case let .disconnecting(_, completion):
            state = .disconnected
            // We choose not to pass the error since client is disconnected, just as they wanted.
            completion(nil)
        case .connected:
            state = .disconnected
        }
    }
    
    func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        logger?.trace("NFCTagReaderSessionDelegate.\(#function)")
        guard case let .connecting(_, completion) = state else {
            let unexpectedState = state
            logger?.trace("delegate called when in unexpected state \(String(describing: unexpectedState))")
            failSession(session, error: ISO7816TagConnectionError.internalError, completion: nil)
            return
        }
        guard tags.count > 0 else {
            assertionFailure("Delegate called with zero tag count")
            failSession(session, error: ISO7816TagConnectionError.nfcNotAvailable, completion: completion)
            return
        }
        guard tags.count == 1, let tag = tags.first else {
            failSession(session, error: ISO7816TagConnectionError.multipleTagsFound, completion: completion)
            return
        }
        guard case .iso7816(let isoTag) = tag else {
            failSession(session, error: ISO7816TagConnectionError.unexpectedTagFound, completion: completion)
            return
        }
        state = .connected(isoTag)
        completion(nil)
    }
    
    private func failSession(_ session: NFCTagReaderSession, error: Error, completion: ConnectionReadyCompletion?) {
        session.invalidate()
        state = .disconnected
        completion?(error)
    }
}
