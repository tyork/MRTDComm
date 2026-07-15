public enum ResponseAPDUStatus: Equatable {
    case success(remainingBytesAvailable: Int)
    case warning(WarningReason)
    case error(ErrorReason)

    public enum WarningReason: Error, Equatable {
        case noInformationGiven
        case triggeredByCard
        case responseDataMayBeCorrupted
        case fileFilledUpByLastWrite
        case endOfRecordReachedEarly
        case selectedFileDeactivated
        case fileControlInfoNotFormattedCorrectly
        case selectedFileInTerminationState
        case noInputDataAvailableFromCardSensor
        case counter
        case unknownWarning
    }
    
    public enum ErrorReason: Error, Equatable {
        case executionError
        case immediateResponseRequiredByCard
        case triggeredByCard
        case noInformationGiven
        case memoryFailure
        case logicalChannelNotSupported
        case secureMessagingNotSupported
        case lastCommandOfTheChainExpected
        case commandChainingNotSupported
        case commandIncompatibleWithFileStructure
        case securityStatusNotSatisfied
        case authMethodBlocked
        case referenceDataNotUsable
        case conditionsOfUseNotSatisfied
        case commandNotAllowedNoActiveEF
        case expectedSecureMessagingObjectsMissing
        case incorrectSecureMessagingDataObjects
        case incorrectParametersInData
        case functionNotSupported
        case fileOrAppNotFound
        case recordNotFound
        case notEnoughSpaceInFile
        case inconsistentCommandSizeTLV
        case incorrectParametersP1P2
        case inconsistentCommandSizeP1P2
        case referencedDataOrReferenceNotFound
        case fileAlreadyExists
        case dedicatedFileNameAlreadyExists
        case generalSecurityError
        case generalWrongLength
        case wrongResponseLengthField(actualLength: Int)
        case instructionCodeNotSupported
        case classNotSupported
        case unknownError
    }
}

extension ResponseAPDUStatus {
    
    public init(sw1: UInt8, sw2: UInt8) {
        switch sw1 {
        case 0x90:
            self = .success(remainingBytesAvailable: 0)
        case 0x61:
            self = .success(remainingBytesAvailable: Int(sw2))
        case 0x62:
            let reason: WarningReason = switch sw2 {
                case 0x00: .noInformationGiven
                case 0x20...0x80: .triggeredByCard
                case 0x81: .responseDataMayBeCorrupted
                case 0x82: .endOfRecordReachedEarly
                case 0x83: .selectedFileDeactivated
                case 0x84: .fileControlInfoNotFormattedCorrectly
                case 0x85: .selectedFileInTerminationState
                case 0x86: .noInputDataAvailableFromCardSensor
                default: .unknownWarning
            }
            self = .warning(reason)
        case 0x63:
            let reason: WarningReason = switch sw2 {
                case 0x00: .noInformationGiven
                case 0x81: .fileFilledUpByLastWrite
                case 0xC0...0xCF: .counter
                default: .unknownWarning
            }
            self = .warning(reason)
        case 0x64:
            let reason: ErrorReason = switch sw2 {
                case 0x00: .executionError
                case 0x01: .immediateResponseRequiredByCard
                case 0x02...0x80: .triggeredByCard
                default: .unknownError
            }
            self = .error(reason)
        case 0x65:
            let reason: ErrorReason = switch sw2 {
                case 0x00: .noInformationGiven
                case 0x81: .memoryFailure
                default: .unknownError
            }
            self = .error(reason)
        case 0x66:
            self = .error(.generalSecurityError)
        case 0x67:
            self = .error(.generalWrongLength)
        case 0x68:
            let reason: ErrorReason = switch sw2 {
                case 0x00: .noInformationGiven
                case 0x81: .logicalChannelNotSupported
                case 0x82: .secureMessagingNotSupported
                case 0x83: .lastCommandOfTheChainExpected
                case 0x84: .commandChainingNotSupported
                default: .unknownError
            }
            self = .error(reason)
        case 0x69:
            let reason: ErrorReason = switch sw2 {
                case 0x00: .noInformationGiven
                case 0x81: .commandIncompatibleWithFileStructure
                case 0x82: .securityStatusNotSatisfied
                case 0x83: .authMethodBlocked
                case 0x84: .referenceDataNotUsable
                case 0x85: .conditionsOfUseNotSatisfied
                case 0x86: .commandNotAllowedNoActiveEF
                case 0x87: .expectedSecureMessagingObjectsMissing
                case 0x88: .incorrectSecureMessagingDataObjects
                default: .unknownError
            }
            self = .error(reason)
        case 0x6A:
            let reason: ErrorReason = switch sw2 {
                case 0x00: .noInformationGiven
                case 0x80: .incorrectParametersInData
                case 0x81: .functionNotSupported
                case 0x82: .fileOrAppNotFound
                case 0x83: .recordNotFound
                case 0x84: .notEnoughSpaceInFile
                case 0x85: .inconsistentCommandSizeTLV
                case 0x86: .incorrectParametersP1P2
                case 0x87: .inconsistentCommandSizeP1P2
                case 0x88: .referencedDataOrReferenceNotFound
                case 0x89: .fileAlreadyExists
                case 0x8A: .dedicatedFileNameAlreadyExists
                default: .unknownError
            }
            self = .error(reason)
        case 0x6B:
            self = .error(.incorrectParametersP1P2)
        case 0x6C:
            self = .error(.wrongResponseLengthField(actualLength: Int(sw2)))
        case 0x6D:
            self = .error(.instructionCodeNotSupported)
        case 0x6E:
            self = .error(sw2 == 0x0 ? .classNotSupported : .unknownError)
        case 0x6F:
            self = .error(.unknownError)
        default:
            self = .error(.unknownError)
        }
    }
}
