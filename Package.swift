// swift-tools-version: 6.3
import PackageDescription

let package = Package(
    name: "MRTDComm",
    platforms: [
        .iOS(.v16)
    ],
    products: [
        .library(
            name: "MRTDComm",
            targets: ["MRTDComm"]
        ),
        .library(
            name: "NFCComm",
            targets: ["NFCComm"]
        )
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-asn1.git", .upToNextMajor(from: "1.0.0")),
    ],
    targets: [
        .target(
            name: "MRTDComm",
            dependencies: [
                "NFCComm",
                .product(name: "SwiftASN1", package: "swift-asn1")
            ]
        ),
        .testTarget(
            name: "MRTDCommTests",
            dependencies: ["MRTDComm"]
        ),
        .target(
            name: "NFCComm"
        ),
        .testTarget(
            name: "NFCCommTests",
            dependencies: ["NFCComm"]
        )
    ],
    swiftLanguageModes: [.v6]
)
