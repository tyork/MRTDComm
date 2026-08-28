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

    /// Indicates which of the standardized domain parameter sets to use. Although it's possible to support
    /// explicit parameters that are defined on the chip, they cannot be secured through PACE so are only
    /// relevant if the inspection system "knows" them to be secure (§9.2.2 of ICAO 9303 pt 11). This
    /// library doesn't attempt to support explicit domain parameters.
    public enum StandardDomainParameters: Equatable {
        case nistP256
        case nistP384
        case nistP521
        case unsupported(Int)

        var id: Int {
            return switch self {
            case .nistP256:
                12
            case .nistP384:
                15
            case .nistP521:
                18
            case .unsupported(let unsupportedId):
                unsupportedId
            }
        }
    }

    public let algorithm: Algorithm
    // Only version 2 is supported/defined in ICAO 9303, so this should always be 2.
    public let version: Int
    public let parameterId: StandardDomainParameters

    public init(algorithm: Algorithm, version: Int, parameterId: StandardDomainParameters) {
        self.algorithm = algorithm
        self.version = version
        self.parameterId = parameterId
    }
}
