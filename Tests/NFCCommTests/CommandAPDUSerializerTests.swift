import Foundation
import Testing
import NFCComm

private let testCLA = UInt8(0x55)
private let testINS = UInt8(0x01)
private let testP1 = UInt8(0x05)
private let testP2 = UInt8(0x09)

@Suite
struct CommandAPDUSerializerTests {

    private let headerData = Data([testCLA, testINS, testP1, testP2])
    private let shortCommandData = Data([UInt8](repeating: 0xA5, count: 255))
    private let maxLengthShortRep = Data([0x0])
    private let maxLengthExtendedRep = Data([0x0, 0x0])
    private let shortLengthShortRep = Data([0xFF])
    private let shortLengthExtendedRep = Data([0x0, 0x0, 0xFF])
    private let extendedLengthExtendedRep = Data([0x0, 0x01, 0x02])
    private let extendedCommandData = Data([UInt8](repeating: 0xE2, count: 258))

    @Test
    func serializeAPDU_noCommandData_noExpectedResponse()  {
        let apdu = makeTestAPDU(commandData: nil, le: .empty)
        let expectedRepresentation = headerData // no response length bytes
        let serializedRepresentation = apdu.serializedRepresentation
        #expect(serializedRepresentation == expectedRepresentation)
    }

    @Test
    func serializeAPDU_noCommandData_largestAvailableResponse()  {
        let apdu = makeTestAPDU(commandData: nil, le: .maximumAvailable)
        let expectedRepresentation = headerData + maxLengthShortRep
        let serializedRepresentation = apdu.serializedRepresentation
        #expect(serializedRepresentation == expectedRepresentation)
    }

    @Test
    func serializeAPDU_noCommandData_shortResponse()  {
        let apdu = makeTestAPDU(commandData: nil, le: .specificLength(255))
        let expectedRepresentation = headerData + shortLengthShortRep
        let serializedRepresentation = apdu.serializedRepresentation
        #expect(serializedRepresentation == expectedRepresentation)
    }

    @Test
    func serializeAPDU_noCommandData_extendedResponse()  {
        let apdu = makeTestAPDU(commandData: nil, le: .specificLength(258))
        let expectedRepresentation = headerData + extendedLengthExtendedRep
        let serializedRepresentation = apdu.serializedRepresentation
        #expect(serializedRepresentation == expectedRepresentation)
    }

    @Test
    func serializeAPDU_shortCommandData_noExpectedResponse()  {
        let apdu = makeTestAPDU(commandData: shortCommandData, le: .empty)
        let expectedRepresentation = headerData + shortLengthShortRep + shortCommandData
        let serializedRepresentation = apdu.serializedRepresentation
        #expect(serializedRepresentation == expectedRepresentation)
    }

    @Test
    func serializeAPDU_shortCommandData_maximumAvailableResponse()  {
        let apdu = makeTestAPDU(commandData: shortCommandData, le: .maximumAvailable)
        let expectedRepresentation = headerData + shortLengthShortRep + shortCommandData + maxLengthShortRep
        let serializedRepresentation = apdu.serializedRepresentation
        #expect(serializedRepresentation == expectedRepresentation)
    }

    @Test
    func serializeAPDU_shortCommandData_shortResponse()  {
        let apdu = makeTestAPDU(commandData: shortCommandData, le: .specificLength(255))
        let expectedRepresentation = headerData + shortLengthShortRep + shortCommandData + shortLengthShortRep
        let serializedRepresentation = apdu.serializedRepresentation
        #expect(serializedRepresentation == expectedRepresentation)
    }

    @Test
    func serializeAPDU_shortCommandData_extendedResponse()  {
        // Extended response length forces representation of all lengths in extended form
        let apdu = makeTestAPDU(commandData: shortCommandData, le: .specificLength(258))
        let expectedRepresentation = headerData + shortLengthExtendedRep + shortCommandData + extendedLengthExtendedRep
        let serializedRepresentation = apdu.serializedRepresentation
        #expect(serializedRepresentation == expectedRepresentation)
    }

    @Test
    func serializeAPDU_extendedCommandData_noExpectedResponse()  {
        let apdu = makeTestAPDU(commandData: extendedCommandData, le: .empty)
        let expectedRepresentation = headerData + extendedLengthExtendedRep + extendedCommandData
        let serializedRepresentation = apdu.serializedRepresentation
        #expect(serializedRepresentation == expectedRepresentation)
    }

    @Test
    func serializeAPDU_extendedCommandData_maximumAvailableResponse()  {
        let apdu = makeTestAPDU(commandData: extendedCommandData, le: .maximumAvailable)
        let expectedRepresentation = headerData + extendedLengthExtendedRep + extendedCommandData + maxLengthExtendedRep
        let serializedRepresentation = apdu.serializedRepresentation
        #expect(serializedRepresentation == expectedRepresentation)
    }

    @Test
    func serializeAPDU_extendedCommandData_shortResponse()  {
        let apdu = makeTestAPDU(commandData: extendedCommandData, le: .specificLength(255))
        let expectedRepresentation = headerData + extendedLengthExtendedRep + extendedCommandData + shortLengthExtendedRep
        let serializedRepresentation = apdu.serializedRepresentation
        #expect(serializedRepresentation == expectedRepresentation)
    }

    @Test
    func serializeAPDU_extendedCommandData_extendedResponse()  {
        // Extended response length forces representation of all lengths in extended form
        let apdu = makeTestAPDU(commandData: extendedCommandData, le: .specificLength(258))
        let expectedRepresentation = headerData + extendedLengthExtendedRep + extendedCommandData + extendedLengthExtendedRep
        let serializedRepresentation = apdu.serializedRepresentation
        #expect(serializedRepresentation == expectedRepresentation)
    }

    private func makeTestAPDU(commandData: Data?, le: CommandAPDU.ExpectedResponseLength) -> CommandAPDU {

        return .init(
            cla: testCLA,
            ins: testINS,
            p1: testP1,
            p2: testP2,
            le: le,
            commandData: commandData
        )
    }
}
