import Foundation

public struct SOD: ASN1TemplateCompatible {
    
    public struct VersionInfo {
        public let ldsVersion: String
        public let unicodeVersion: String
        
        public init(ldsVersion: String, unicodeVersion: String) {
            self.ldsVersion = ldsVersion
            self.unicodeVersion = unicodeVersion
        }
    }
    
    public enum DataGroupId: Int {
        case DG1 = 1
        case DG2
        case DG3
        case DG4
        case DG5
        case DG6
        case DG7
        case DG8
        case DG9
        case DG10
        case DG11
        case DG12
        case DG13
        case DG14
        case DG15
        case DG16
    }
    
    public let version: Int
    public let hashAlgorithm: [UInt]
    public let dataGroupHashValues: [DataGroupId: Data]
    public let versionInfo: VersionInfo?
    
    public init(version: Int, hashAlgorithm: [UInt], dataGroupHashValues: [DataGroupId: Data], versionInfo: VersionInfo?) {
        self.version = version
        self.hashAlgorithm = hashAlgorithm
        self.dataGroupHashValues = dataGroupHashValues
        self.versionInfo = versionInfo
    }
}
