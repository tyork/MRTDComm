import Foundation
import Testing
import NFCComm
@testable import MRTDComm

@Suite
struct SecureCommandEncryptorTests {
    
    let keys = SecureSessionKeys(
        encryptionKeys: [
            0x97,0x9E,0xC1,0x3B,0x1C,0xBF,0xE9,0xDC,
            0xD0,0x1A,0xB0,0xFE,0xD3,0x07,0xEA,0xE5,
            0x97,0x9E,0xC1,0x3B,0x1C,0xBF,0xE9,0xDC
        ],
        macKeys: [
            0xF1,0xCB,0x1F,0x1F,0xB5,0xAD,0xF2,0x08,
            0x80,0x6B,0x89,0xDC,0x57,0x9D,0xC1,0xF8,
            0xF1,0xCB,0x1F,0x1F,0xB5,0xAD,0xF2,0x08
        ]
    )
    
    let encryptor = SecureCommandEncryptor(encryptionService: BACEncryptionService(), logger: nil)

    @Test func testEncryption_SelectEF() async throws {
        
        let apdu = CommandAPDU(
            cla: 0x0,
            ins: 0xA4,
            p1: 0x02,
            p2: 0x0C,
            le: .empty,
            commandData: .init([0x01, 0x1E])
        )
        
        let ssc: UInt64 = 0x887022120C06C227
        
        let secureAPDU = try encryptor.encryptCommand(apdu, ssc: ssc, sessionKeys: keys)
        
        #expect(secureAPDU.cla == 0x0C)
        #expect(secureAPDU.ins == 0xA4)
        #expect(secureAPDU.p1 == 0x02)
        #expect(secureAPDU.p2 == 0x0C)
        #expect(secureAPDU.commandData!.asHexString == "8709016375432908C044F68E08BF8B92D635FF24F8")
        #expect(secureAPDU.le == .maximumAvailable)
    }
    
    @Test func testEncryption_ReadEF() async throws {
        
        let apdu = CommandAPDU(
            cla: 0x0,
            ins: 0xB0,
            p1: 0x0,
            p2: 0x0,
            le: .specificLength(0x04),
            commandData: nil
        )
        
        let ssc: UInt64 = 0x887022120C06C229
        
        let secureAPDU = try encryptor.encryptCommand(apdu, ssc: ssc, sessionKeys: keys)
        
        #expect(secureAPDU.cla == 0x0C)
        #expect(secureAPDU.ins == 0xB0)
        #expect(secureAPDU.p1 == 0x0)
        #expect(secureAPDU.p2 == 0x0)
        #expect(secureAPDU.commandData!.asHexString == "9701048E08ED6705417E96BA55")
        #expect(secureAPDU.le == .maximumAvailable)
    }

}
