import MRTDComm
import NFCComm
import Foundation

final class ISO7816TagConnectionStub {
    
    private(set) var capturedCommands: [CommandAPDU] = []
    
    private(set) var preparedResponses: [Result<ResponseAPDU, Error>] = []
    
    private var nextResponseIndex: Int? = nil
    
    func reset() {
        nextResponseIndex = nil
        capturedCommands = []
        preparedResponses = []
    }
    
    func beginSessionWithPreparedResponses(_ responses: [Result<ResponseAPDU, Error>]) {
        reset()
        guard !responses.isEmpty else {
            return
        }
        nextResponseIndex = 0
        preparedResponses = responses
    }
}

extension ISO7816TagConnectionStub: ISO7816TagConnectionProtocol {
    
    enum StubError: Error {
        case noStubbedResponseAvailable
    }

    var isDisconnected: Bool {
        get async {
            false
        }
    }
    
    func disconnect() async throws {
        
    }

    func sendCommandAndGetResponseData(_ command: CommandAPDU) async throws -> ResponseAPDU {
        capturedCommands.append(command)
        guard let stubResponseIndex = nextResponseIndex, stubResponseIndex < preparedResponses.count else {
            throw StubError.noStubbedResponseAvailable
        }
        let result = switch preparedResponses[stubResponseIndex] {
        case .success(let success):
            success
        case .failure(let failure):
            throw failure
        }
        nextResponseIndex = stubResponseIndex + 1
        return result
    }
}
