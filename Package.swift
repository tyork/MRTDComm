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
    targets: [
        .target(
            name: "MRTDComm",
            dependencies: ["NFCComm"]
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
