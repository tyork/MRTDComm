import Foundation

/// The concept of being able to send and receive data from an ISO-7816 compatible NFC tag, asynchronously.
public protocol ISO7816TagConnectionProtocol {
    /// Send an APDU to an ISO-7816 compatible NFC tag and return the corresponding response APDU.
    ///
    /// > If no ISO-7816 tag is currently connected, this method will cause a connection attempt and suspend until one is obtained.
    /// > If the connection attempt fails the method will throw - it doesn't implement any retry strategy itself.
    func sendCommandAndGetResponseData(_ command: CommandAPDU) async throws -> ResponseAPDU
    
    /// `true` if the underlying connection to the NFC tag is disconnected.
    ///
    /// Stateful layers relying on this interface can check this value before sending a command to see if
    /// they should purge their own state before sending their next command.
    var isDisconnected: Bool { get async }
    
    /// Call this when done with the connection to the tag.
    func disconnect() async throws
}

extension ISO7816TagConnectionProtocol {
    
    /// Send a command without expecting a response (although ensuring the command is received successfully).
    public func sendCommand(_ command: CommandAPDU) async throws {
        let responseAPDU = try await sendCommandAndGetResponseData(command)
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
    /// NFC chips are not required to return large files in one extended response APDU, so chip users frequently need to
    /// request a file from the chip in chunks and stich the chunks together themselves.
    /// This extension on `ISO7816TagConnectionProtocol` allows any implementing connection type to be used to
    /// retrieve such files in a single async call.
    /// - Parameter commandFactoryWithOffset: Accepts the current offset into the file (in bytes) and returns a
    ///   command APDU for reading the next chunk from that offset. The caller must decide on the appropriate chunk size
    ///   and incorporate the offset into the APDU they return.
    /// - Returns: The requested file's complete content.
    ///
    /// > The semantics are transactional, so if some chunks are read successfully and
    /// > then an error occurs, you will only receive the error, not the partial data.
    public func readAllDataAvailableWithCommandFactory(_ commandFactoryWithOffset: (UInt16) -> CommandAPDU) async throws -> Data {
        var allData = Data()
        var offset: UInt16 = 0
        while offset < 0xFFFF {
            let response = try await sendCommandAndGetResponseData(commandFactoryWithOffset(offset))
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
