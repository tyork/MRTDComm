struct PlatformRandomBytesSource: RandomBytesSource {

    func getRandomBytes(_ length: Int) -> [UInt8] {
        // on iOS, the underlying generator here is arc4random
        (0..<length).map { _ in UInt8.random(in: UInt8.min...UInt8.max) }
    }
}
