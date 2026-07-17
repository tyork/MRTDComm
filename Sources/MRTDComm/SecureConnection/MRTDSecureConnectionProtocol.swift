import Foundation
import NFCComm

/// Represents a secure connection to an eMRTD.
public protocol MRTDSecureConnectionProtocol {

    /// Send a command over the secure connection to an eMRTD.
    ///
    /// > If a connection has not yet been established then an attempt is made to scan for a tag and
    /// > connect before sending the command. If the connection attempt fails the method will
    /// > throw - it doesn't implement any retry strategy itself.
    func sendAndReceiveSecurely(command: CommandAPDU) async throws -> ResponseAPDU

    /// Call this when done with the connection to the tag.
    func disconnect() async throws
}

extension MRTDSecureConnectionProtocol {

    /// Send a command without expecting a response (although ensuring the command is received successfully).
    public func sendSecurely(command: CommandAPDU) async throws {
        let responseAPDU = try await sendAndReceiveSecurely(command: command)
        switch responseAPDU.status {
        case .success:
            return
        case .warning(let warningReason):
            throw warningReason
        case .error(let errorReason):
            throw errorReason
        }
    }

    /// Read a large file over multiple commands until it's complete.
    ///
    /// eMRTD chips are not required to return large files in one extended response APDU, so users frequently need to
    /// request a file from the chip in chunks and stich the chunks together themselves.
    /// This extension on `MRTDSecureConnectionProtocol` allows any implementing connection type to be used to
    /// retrieve such files in a single async call.
    ///
    /// > The semantics are transactional, so if some chunks are read successfully and
    /// > then an error occurs, you will only receive the error, not the partial data.
    ///
    /// - Parameter commandFactoryWithOffset: a closure that accepts the current offset into the file (in bytes)
    ///   and returns a command APDU for reading the next chunk from that offset. The caller must decide on the
    ///   appropriate chunk size and incorporate the offset into the APDU they return.
    /// - Returns: The requested file's complete content.
    public func readAllDataAvailableWithCommandFactory(_ commandFactoryWithOffset: (UInt16) -> CommandAPDU) async throws -> Data {
        var allData = Data()
        var offset: UInt16 = 0
        while offset < 0xFFFF {
            let response = try await sendAndReceiveSecurely(command: commandFactoryWithOffset(offset))
            guard let payload = response.payload else {
                break
            }
            allData.append(payload)
            guard payload.count < Int(UInt16.max - offset) else {
                break // throw
            }
            offset += UInt16(payload.count)
            guard response.isSuccess else {
                break
            }
        }
        return allData
    }
}
