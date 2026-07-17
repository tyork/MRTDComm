import Foundation
import Testing
import NFCComm
@testable import MRTDComm

@Suite
struct PACESecureSessionInitiatorTests {

    let connection: ISO7816TagConnectionProtocol
    let bytesSource: RandomBytesSource
    let password: MRTDAccessPassword
    let sut: PACESecureSessionInitiator
    
    init() {
        password = MRTDAccessPassword(source: .mrz, content: "T22000129364081251010318".compactMap(\.asciiValue))
        connection = ISO7816TagConnectionStub()
        bytesSource = StubRandomBytesSource()
        sut = .init(
            connection: connection,
            encryptionService: PACEEncryptionService(),
            randomBytesSource: bytesSource,
            password: password,
            paceInfo: .init(
                algorithm: .init(
                    type: .AES_CMAC(.small),
                    mapping: .generic,
                    exchangeBasis: .ellipticCurve
                ),
                version: 2,
                parameterId: 0x0D
            ),
            logger: nil
        )
    }

    @Test
    func testMutualAuth() async throws {
        let sessionParameters = try await sut.startSecureSession()
        #expect(sessionParameters.initialSSC == 0)
        #expect(sessionParameters.keys.encryptionKeys == .init(withHexString: "F5F0E35C0D7161EE6724EE513A0D9A7F")!)
        #expect(sessionParameters.keys.macKeys == .init(withHexString: "FE251C7858B356B24514B3BD5F4297D1")!)
    }
    
}
