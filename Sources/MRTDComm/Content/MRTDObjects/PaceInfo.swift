public struct PaceInfo: Equatable {
        
    public struct Algorithm: Equatable {

        public enum ExchangeBasis {
            case integer
            case ellipticCurve
        }
        
        public enum Mapping {
            case generic
            case integrated
        }
        
        public enum AlgoType: Equatable {
            
            public enum BlockSize: Int {
                case small = 128
                case medium = 192
                case large = 256
            }

            case threeDES_CBC
            case AES_CMAC(BlockSize)
        }
        
        public let type: AlgoType
        public let mapping: Mapping
        public let exchangeBasis: ExchangeBasis
        
        public init(type: AlgoType, mapping: Mapping, exchangeBasis: ExchangeBasis) {
            self.type = type
            self.mapping = mapping
            self.exchangeBasis = exchangeBasis
        }
    }
    
    public let algorithm: Algorithm
    public let version: Int
    public let parameterId: Int
    
    public init(algorithm: Algorithm, version: Int, parameterId: Int) {
        self.algorithm = algorithm
        self.version = version
        self.parameterId = parameterId
    }
}
