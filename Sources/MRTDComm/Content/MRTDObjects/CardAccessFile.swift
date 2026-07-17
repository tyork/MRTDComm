public struct CardAccessFile: ASN1TemplateCompatible {
        
    public let paceInfo: PaceInfo?
    
    public init(paceInfo: PaceInfo?) {
        self.paceInfo = paceInfo
    }
}
