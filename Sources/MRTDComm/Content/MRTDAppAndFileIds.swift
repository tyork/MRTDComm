import Foundation

public typealias MRTDAppId = [UInt8]
public typealias MRTDFileId = UInt16
public typealias MRTDShortFileId = UInt8

public enum MRTDAppsAndFiles {
    
    public enum MasterFile {
        public static let efCardAccess: MRTDShortFileId = 0x1C // ICAO 9303 part 10, §3.11.3
        public static let efCardSecurity: MRTDShortFileId = 0x1D // ICAO 9303 part 10, §3.11.4
    }
    
    // ICAO 9303 part 10, §4
    public enum LDS1 {
        public static let aid: MRTDAppId = [0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01]
        
        public static let efDG1: MRTDShortFileId = 0x01 // "Data Group 1, MRZ data", ICAO 9303 part 10, §4.7.1
        public static let efDG2: MRTDShortFileId = 0x02 // "Data Group 2, Biometric/Face", §4.7.2
        public static let efDG3: MRTDShortFileId = 0x03 // "Data Group 3, Biometric/Fingerprint", §4.7.3
        public static let efDG4: MRTDShortFileId = 0x04 // "Data Group 4, Biometric/Iris", §4.7.4
        public static let efDG5: MRTDShortFileId = 0x05 // "Data Group 5, Displayed portrait", §4.7.5
        public static let efDG6: MRTDShortFileId = 0x06 // "Data Group 6, (Reserved)"
        public static let efDG7: MRTDShortFileId = 0x07 // "Data Group 7, Displayed Signature or Usual Mark", §4.7.7
        public static let efDG8: MRTDShortFileId = 0x08 // "Data Group 8, (Reserved/Proprietary)"
        public static let efDG9: MRTDShortFileId = 0x09 // "Data Group 9, (Reserved/Proprietary)"
        public static let efDG10: MRTDShortFileId = 0x0A // "Data Group 10, (Reserved/Proprietary)"
        public static let efDG11: MRTDShortFileId = 0x0B // "Data Group 11, Additional Personal Details", §4.7.MRTDShortFileId
        public static let efDG12: MRTDShortFileId = 0x0C // "Data Group 12, Additional Document Details", §4.7.12
        public static let efDG13: MRTDShortFileId = 0x0D // "Data Group 13, Optional Details", §4.7.13
        public static let efDG14: MRTDShortFileId = 0x0E // "Data Group 14, Security options", §4.7.14
        public static let efDG15: MRTDShortFileId = 0x0F // "Data Group 15, Active Auth Public Key", §4.7.15
        public static let efDG16: MRTDShortFileId = 0x10 // "Data Group 16, Persons to Notify", §4.7.16
        public static let efSOD: MRTDShortFileId = 0x1D // "Document security object"
        public static let efCOM: MRTDShortFileId = 0x1E // "Common data"
    }
}
