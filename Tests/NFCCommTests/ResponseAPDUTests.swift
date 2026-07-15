import Foundation
import Testing
import NFCComm

@Suite
struct ResponseAPDUTests {

    let successRangeWithResponseBody: ClosedRange<UInt16> = 0x6100...0x61FF
    let successRangeNoResponseBody: ClosedRange<UInt16> = 0x9000...0x90FF
    let warningRange: ClosedRange<UInt16> = 0x6200...0x63FF
    let errorRanges: [ClosedRange<UInt16>] = [
        0x0000...0x60FF,
        0x6400...0x8FFF,
        0x9100...0xFFFF
    ]

    @Test
    func statusWord() {
        let apdu = ResponseAPDU(statusWord: 0xFA05, payload: nil)
        #expect(apdu.sw1 == 0xFA)
        #expect(apdu.sw2 == 0x05)
        #expect(apdu.statusWord == 0xFA05)
    }

    @Test
    func successStatus_NoResponseData() {
        for i in successRangeNoResponseBody {
            let apdu = ResponseAPDU(statusWord: i, payload: nil)
            #expect(apdu.status == .success(remainingBytesAvailable: 0))
            #expect(apdu.isSuccess)
        }
    }

    @Test
    func successStatus_WithResponseData() {
        for i in successRangeWithResponseBody {
            let expectedBytes = Int(i - successRangeWithResponseBody.lowerBound)
            let apdu = ResponseAPDU(statusWord: i, payload: nil)
            #expect(apdu.status == .success(remainingBytesAvailable: expectedBytes))
            #expect(apdu.isSuccess)
        }
    }

    @Test
    func warningStatus() {
        for i in warningRange {
            let apdu = ResponseAPDU(statusWord: i, payload: nil)
            let isWarning = switch apdu.status {
            case .warning:
                true
            case .success, .error:
                false
            }

            #expect(isWarning)
            #expect(!apdu.isSuccess)
        }
    }

    @Test
    func errorStatus() {
        for errorRange in errorRanges {
            for i in errorRange {
                let apdu = ResponseAPDU(statusWord: i, payload: nil)
                let isError = switch apdu.status {
                case .error:
                    true
                case .success, .warning:
                    false
                }

                #expect(isError)
                #expect(!apdu.isSuccess)
            }
        }
    }
}

