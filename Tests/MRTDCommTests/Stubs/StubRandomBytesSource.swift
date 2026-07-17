@testable import MRTDComm

final class StubRandomBytesSource: RandomBytesSource {
    
    var stubRandomBytes: [UInt8] = [1,2,3,4,5,6,7,8]
    private var index: Int = 0
    
    func getRandomBytes(_ length: Int) -> [UInt8] {
        guard index + length <= stubRandomBytes.count  else {
            fatalError("Insufficient random bytes in stub")
        }
        let nextChunk = Array(stubRandomBytes[index..<(index+length)])
        index += length
        return nextChunk
    }
    
    func reset() {
        stubRandomBytes = [1,2,3,4,5,6,7,8]
        index = 0
    }
}
