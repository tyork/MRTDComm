import Foundation
import Testing
import NFCComm

@Suite
struct ByteUtilsTests {

    let testBytes: [UInt8] = [0x0, 0x10, 0xa, 0xf, 0xf0, 0xF9, 0xFA, 0xff]
    let testBytesAsHexString = "00100A0FF0F9FAFF"

    @Test
    func convertHexBytesToData() {
        let dataFromByteArray = Data(testBytes)
        let dataFromHexString = Data(withHexString: testBytesAsHexString)
        #expect(dataFromByteArray == dataFromHexString)
    }

    @Test
    func convertDataToHexBytes() {
        let data = Data(testBytes)
        let hexString = data.asHexString
        #expect(hexString == testBytesAsHexString)
    }

    @Test
    func arrayOfUInt8AsHexString() {
        let hexString = testBytes.asHexString
        #expect(hexString == testBytesAsHexString)
    }

    @Test
    func byteRepresentationNetworkUInt32() {
        let largeInteger: UInt32 = 0xFA01FB02
        let networkBytes = largeInteger.asNetworkOrderBytes
        #expect(networkBytes == [0xFA, 0x01, 0xFB, 0x02])
    }

    @Test
    func byteRepresentationNetworkUInt16() {
        let largeInteger: UInt16 = 513
        let networkBytes = largeInteger.asNetworkOrderBytes
        #expect(networkBytes == [0x02, 0x01])
    }
}
