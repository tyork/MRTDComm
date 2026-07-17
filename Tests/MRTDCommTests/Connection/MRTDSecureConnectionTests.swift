import Foundation
import Testing
import NFCComm
@testable import MRTDComm

@Suite
struct MRTDSecureConnectionTests {
        
    @Test
    func testBACSessionStartAndRequestSequence() async throws {

        // Input MRZ string for BAC authentication, from series of examples in Appendix D, ICAO 9303 part 11
        let password: [UInt8] = "L898902C<369080619406236".compactMap { $0.asciiValue }
        
        // Random data selected by the IC (also taken from examples in Appendix D, ICAO 9303 pt 11)
        let rnd_ic: [UInt8] = [0x46,0x08,0xF9,0x19,0x88,0x70,0x22,0x12]
        let e_ic_and_m_ic: [UInt8] = [
            0x46,0xB9,0x34,0x2A,0x41,0x39,0x6C,0xD7,0x38,0x6B,0xF5,0x80,0x31,0x04,0xD7,0xCE,0xDC,0x12,0x2B,0x91,0x32,0x13,0x9B,0xAF,0x2E,0xED,0xC9,0x4E,0xE1,0x78,0x53,0x4F,0x2F,0x2D,0x23,0x5D,0x07,0x4D,0x74,0x49
        ]
        
        // Random data selected by the inspection system (app), again from Appendix D
        let rnd_ifd: [UInt8] = [0x78,0x17,0x23,0x86,0x0C,0x06,0xC2,0x26]
        let k_ifd: [UInt8] = [0x0B,0x79,0x52,0x40,0xCB,0x70,0x49,0xB0,0x1C,0x19,0xB3,0x3E,0x32,0x80,0x4F,0x0B]
        
        let allExpectedCommands: [CommandAPDU] = [
            // SELECT MASTER FILE
            .selectMasterFile(),
            // GET PACE INFO
            .selectElementaryFileByShortId(MRTDAppsAndFiles.MasterFile.efCardAccess),
            // GET CHALLENGE
            .init(cla: 0x0, ins: 0x84, p1: 0x0, p2: 0x0, le: .specificLength(0x08), commandData: nil),
            // EXTERNAL AUTHENTICATE
            .init(cla: 0x0, ins: 0x82, p1: 0x0, p2: 0x0, le: .specificLength(0x28), commandData: .init(withHexString: "72C29C2371CC9BDB65B779B8E8D37B29ECC154AA56A8799FAE2F498F76ED92F25F1448EEA8AD90A7")),
            // SELECT EF.COM
            .init(cla: 0x0C, ins: 0xA4, p1: 0x02, p2: 0x0C, le: .maximumAvailable, commandData: .init(withHexString: "8709016375432908C044F68E08BF8B92D635FF24F8")),
            // READ 4 bytes
            .init(cla: 0x0C, ins: 0xB0, p1: 0x0, p2: 0x0, le: .maximumAvailable, commandData: .init(withHexString: "9701048E08ED6705417E96BA55")),
            // READ 12 bytes
            .init(cla: 0x0C, ins: 0xB0, p1: 0x0, p2: 0x04, le: .maximumAvailable, commandData: .init(withHexString: "9701128E082EA28A70F3C7B535"))
        ]

        let allExpectedResponses: [ResponseAPDU] = [
            // These two responses are to indicate that the CardAccess file does not exist, triggering BAC
            .init(statusWord: 0x9000, payload: nil),
            .init(statusWord: 0x6A82, payload: nil),
            // These two responses are the BAC key exchange / session set up
            .init(statusWord: 0x9000, payload: Data(rnd_ic)), // GET CHALLENGE
            .init(statusWord: 0x9000, payload: Data(e_ic_and_m_ic)), // EXTERNAL AUTHENTICATE
            // These three responses are encrypted and follow from commands made by the inspection system to select files and retrieve data once authenticated
            // Select EF.COM
            .init(statusWord: 0x9000, payload: Data(withHexString: "990290008E08FA855A5D4C50A8ED9000")),
            // Read four bytes
            .init(statusWord: 0x6112, payload: Data(withHexString: "8709019FF0EC34F9922651990290008E08AD55CC17140B2DED9000")),
            // Read more bytes
            .init(statusWord: 0x9000, payload: Data(withHexString: "871901FB9235F4E4037F2327DCC8964F1F9B8C30F42C8E2FFF224A990290008E08C8B2787EAEA07D749000"))
        ]

        // The client is preloaded with responses we expect from the chip on the eMRTD, from Appendix D
        let clientStub = ISO7816TagConnectionStub()
        clientStub.beginSessionWithPreparedResponses(allExpectedResponses.map { .success($0) })
        
        let randomSource = StubRandomBytesSource()
        randomSource.stubRandomBytes = rnd_ifd + k_ifd

        let sessionFactory = SecureSessionFactory(
            password: .init(source: .mrz, content: password),
            connection: clientStub,
            logger: nil,
            randomBytesSource: randomSource)

        let connection = MRTDSecureConnection(sessionFactory: sessionFactory, connection: clientStub, logger: nil)
        
        let apduGetEFCOM = CommandAPDU.selectElementaryFileByShortId(MRTDAppsAndFiles.LDS1.efCOM)
        let apduReadFirstFourBytes = CommandAPDU.readSelectedElementaryFile(offset: 0, maximumResponseBytes: 0x04)
        let apduReadRemainingBytes = CommandAPDU.readSelectedElementaryFile(offset: 0x04, maximumResponseBytes: 0x12)
        
        // Request EF.COM
        let efComResponse = try await connection.sendAndReceiveSecurely(command: apduGetEFCOM)
        #expect(efComResponse.payload == nil)
        // Read four bytes of it
        #expect(try await connection.sendAndReceiveSecurely(command: apduReadFirstFourBytes) == .init(statusWord: 0x6112, payload: Data(withHexString: "60145F01")))
        // Read rest of it
        #expect(try await connection.sendAndReceiveSecurely(command: apduReadRemainingBytes) == .init(statusWord: 0x9000, payload: Data(withHexString: "04303130365F36063034303030305C026175")))
        #expect(clientStub.capturedCommands == allExpectedCommands)
    }
}
