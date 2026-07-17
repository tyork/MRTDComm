import Foundation

extension SOD {
    public static func extract(_ data: Data) throws -> SOD {
        return try SOD(asn1EncodedData: data)
    }
}

extension SOD {
    
    init(asn1Template template: EFSODTemplate) {
        // Safe to use in a dictionary as long as each case in DataGroupId is unique.
        let hashValues: [(DataGroupId, Data)] = template.contentInfo.dataGroupHashValues.dataGroupHashValues.compactMap { hashValueTemplate in
            guard let dgNumber = DataGroupId(rawValue: hashValueTemplate.dataGroupNumber) else {
                return nil
            }
            let hash = Data(Array(hashValueTemplate.dataGroupHashValue.bytes))
            return (dgNumber, hash)
        }
        
        let versionInfo: VersionInfo? = template.contentInfo.versionInfo.flatMap { versionInfoTemplate in
            guard let ldsVersion = String(data: Data(Array(versionInfoTemplate.ldsVersion.bytes)), encoding: .ascii), let unicodeVersion = String(data: Data(Array(versionInfoTemplate.unicodeVersion.bytes)), encoding: .ascii) else {
                return nil
            }
            return SOD.VersionInfo(ldsVersion: ldsVersion, unicodeVersion: unicodeVersion)
        }
        
        self.init(
            version: template.contentInfo.version,
            hashAlgorithm: template.contentInfo.hashAlgorithm.algorithm.oidComponents,
            dataGroupHashValues: .init(uniqueKeysWithValues: hashValues),
            versionInfo: versionInfo
        )
    }
}
