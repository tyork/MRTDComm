import Testing
import Foundation
@testable import MRTDComm

@Suite
struct MRTDCardAccessFileExtractorTests {
        
    @Test func testReadCardAccessFile_PaceInfo() async throws {
        
        let paceData = Data([0x31,0x14,0x30,0x12,0x6,0xa,0x4,0x0,0x7f,0x0,0x7,0x2,0x2,0x4,0x2,0x4,0x2,0x1,0x2,0x2,0x1,0xc])
        
        let cardAccessFile = try CardAccessFile.extract(paceData)
        
        let expectedCAF = PaceInfo(
            algorithm: .init(
                type: .AES_CMAC(.large),
                mapping: .generic,
                exchangeBasis: .ellipticCurve
            ),
            version: 2,
            parameterId: 12
        )
        
        #expect(cardAccessFile.paceInfo == expectedCAF)
    }
}
