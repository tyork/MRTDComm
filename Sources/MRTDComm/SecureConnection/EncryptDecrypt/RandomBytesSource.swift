/// It's convenient to make the source of random bytes injectible for making unit tests deterministic.
/// It allows us to lift the example authentication for BAC out of Appendix D-1 of ICAO 9303 part 11
/// and convert it to a unit test.
protocol RandomBytesSource {
    func getRandomBytes(_ length: Int) -> [UInt8]
}
