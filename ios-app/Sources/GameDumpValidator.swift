import Foundation

public enum DumpValidationState: Equatable {
    case missingFolder(expectedPath: String)
    case missingEboot(expectedPath: String)
    case missingGameMetadata(expectedPath: String)
    case encryptedRetailSelfDetected
    case invalidBinaryFormat
    case ready(ebootSizeMB: Double, containerFormat: String)
}

public enum MemoryDeviceTier: String, Equatable {
    case iPhoneAir12GB     = "iPhone Air (A19 Pro — 12 GB LPDDR5X)"
    case appleSilicon8GB   = "Apple Silicon 8 GB (Jetsam Ajustado)"
    case constrainedSub8GB = "Abaixo de 8 GB (Risco Alto de Jetsam)"

    public static func classify(physicalRAMBytes: UInt64) -> MemoryDeviceTier {
        if physicalRAMBytes >= 11_000_000_000 {
            return .iPhoneAir12GB
        } else if physicalRAMBytes >= 7_500_000_000 {
            return .appleSilicon8GB
        } else {
            return .constrainedSub8GB
        }
    }

    /// Recommended Orbis Direct + Flexible memory pools (16 KiB page aligned) per iOS RAM tier
    public var recommendedOrbisPools: (directBytes: UInt64, flexibleBytes: UInt64) {
        switch self {
        case .iPhoneAir12GB:
            // 12 GB LPDDR5X iPhone Air: full 5.0 GB Direct + 1.0 GiB Flexible comfortably below ~8.5 GB Jetsam ceiling
            return (5_000_007_168, 1_073_741_824)
        case .appleSilicon8GB:
            // 8 GB devices: 4.5 GB Direct + 512 MiB Flexible under ~5.8 GB Jetsam ceiling
            return (4_500_004_864, 536_870_912)
        case .constrainedSub8GB:
            return (3_499_999_232, 268_435_456)
        }
    }
}

public struct SystemDiagnostics {
    public let physicalRAMGB: Double
    public let availableJetsamGB: Double
    public let directPoolTargetGB: Double
    public let flexiblePoolTargetGB: Double
    public let memoryTier: MemoryDeviceTier
    public let hasIncreasedMemoryEntitlement: Bool
    public let staticAOTActive: Bool
    public let jitActive: Bool
    public let dumpState: DumpValidationState
    public let gameFolderName: String
}

public enum GameDumpValidator {
    private static let selfMagic: [UInt8] = [0x4F, 0x15, 0x3D, 0x1D]
    private static let elfMagic: [UInt8]  = [0x7F, 0x45, 0x4C, 0x46]
    private static let selfSegFlagEncrypted: UInt64 = 0x2

    /// Inspects device RAM/Jetsam tiers (including 12 GB iPhone Air A19 Pro) and Bloodborne v1.09 dump state.
    public static func inspectEnvironment() -> SystemDiagnostics {
        let docsURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        var path = [CChar](repeating: 0, count: 1024)
        let found = docsURL.path.withCString { documents in
            path.withUnsafeMutableBufferPointer {
                bbios_hle_find_game_root(documents, $0.baseAddress, $0.count) == 0
            }
        }
        let rootPath = found ? path.withUnsafeBufferPointer { String(cString: $0.baseAddress!) } :
            docsURL.appendingPathComponent("games", isDirectory: true).path
        let gameURL = URL(fileURLWithPath: rootPath, isDirectory: true)
        let ebootURL = gameURL.appendingPathComponent("eboot.bin", isDirectory: false)

        // Leave the game folder for the user to copy as a whole.
        let savesURL = docsURL.appendingPathComponent("saves/CUSA03173", isDirectory: true)
        try? FileManager.default.createDirectory(at: savesURL, withIntermediateDirectories: true)

        let hostPhysicalRAM = ProcessInfo.processInfo.physicalMemory
        let preTier = MemoryDeviceTier.classify(physicalRAMBytes: hostPhysicalRAM)
        let pools = preTier.recommendedOrbisPools

        _ = bbios_memory_init(pools.directBytes, pools.flexibleBytes)
        var stats = bbios_memory_stats_t()
        bbios_memory_get_stats(&stats)

        let reportedPhysical = stats.physical_ram_bytes > 0 ? stats.physical_ram_bytes : hostPhysicalRAM
        let resolvedTier: MemoryDeviceTier = stats.is_12gb_class_device
            ? .iPhoneAir12GB
            : MemoryDeviceTier.classify(physicalRAMBytes: reportedPhysical)
        let effectiveDirect = stats.recommended_direct_bytes > 0 ? stats.recommended_direct_bytes : pools.directBytes
        let effectiveFlex = stats.recommended_flex_bytes > 0 ? stats.recommended_flex_bytes : pools.flexibleBytes
        let executable = validateEboot(at: ebootURL, dvdrootPath: gameURL.path)
        var dumpState = executable
        if case .ready = executable {
            let metadata = gameURL.appendingPathComponent("sce_sys/param.sfo").path
            if !FileManager.default.isReadableFile(atPath: metadata) {
                dumpState = .missingGameMetadata(expectedPath: metadata)
            }
        }

        return SystemDiagnostics(
            physicalRAMGB: Double(reportedPhysical) / 1_073_741_824.0,
            availableJetsamGB: Double(stats.jetsam_safe_budget_bytes) / 1_073_741_824.0,
            directPoolTargetGB: Double(effectiveDirect) / 1_073_741_824.0,
            flexiblePoolTargetGB: Double(effectiveFlex) / 1_073_741_824.0,
            memoryTier: resolvedTier,
            hasIncreasedMemoryEntitlement: stats.has_increased_memory_limit,
            staticAOTActive: true,
            jitActive: bbios_ios_is_jit_available(),
            dumpState: dumpState,
            gameFolderName: gameURL.lastPathComponent
        )
    }

    public static func validateEboot(at ebootURL: URL, dvdrootPath: String) -> DumpValidationState {
        guard FileManager.default.fileExists(atPath: dvdrootPath) else {
            return .missingFolder(expectedPath: dvdrootPath)
        }
        guard FileManager.default.fileExists(atPath: ebootURL.path) else {
            return .missingEboot(expectedPath: ebootURL.path)
        }
        guard let handle = try? FileHandle(forReadingFrom: ebootURL),
              let headerData = try? handle.read(upToCount: 4096),
              headerData.count >= 4 else {
            return .invalidBinaryFormat
        }
        try? handle.close()

        let attrs = try? FileManager.default.attributesOfItem(atPath: ebootURL.path)
        let fileSize = (attrs?[.size] as? UInt64) ?? UInt64(headerData.count)
        return classifyEbootHeader(headerData, fileSizeBytes: fileSize)
    }

    /// Distinguishes unencrypted PS4 FSELF (`0x4F 0x15 0x3D 0x1D` with `(seg_flags & 0x2) == 0` and embedded ELF64),
    /// pure unwrapped ELF64 (`0x7F 'E' 'L' 'F'`), and retail encrypted PS4 SELF (`(seg_flags & 0x2) != 0` or missing ELF64).
    public static func classifyEbootHeader(_ headerData: Data, fileSizeBytes: UInt64) -> DumpValidationState {
        let bytes = [UInt8](headerData)
        guard bytes.count >= 4 else {
            return .invalidBinaryFormat
        }

        let sizeMB = Double(fileSizeBytes) / 1_048_576.0
        let magic = Array(bytes[0..<4])

        // Case 1: Pure unwrapped ELF64 binary
        if magic == elfMagic {
            return .ready(ebootSizeMB: sizeMB, containerFormat: "ELF64 Puro")
        }

        // Case 2: PS4 SELF / FSELF container (0x4F 0x15 0x3D 0x1D)
        if magic == selfMagic {
            // FSELF header requires at least 0x20 bytes to read `num_segments` (UInt16 LE at 0x18)
            guard bytes.count >= 0x20 else {
                return .encryptedRetailSelfDetected
            }

            let numSegments = Int(UInt16(bytes[0x18]) | (UInt16(bytes[0x19]) << 8))
            guard numSegments > 0 && numSegments <= 64 else {
                return .encryptedRetailSelfDetected
            }

            let elfOffset = 0x20 + numSegments * 32
            guard bytes.count >= elfOffset + 4 else {
                return .encryptedRetailSelfDetected
            }

            // Check segment flags (32-byte entries starting at 0x20; `flags` UInt64 LE at +0)
            for segIdx in 0..<numSegments {
                let segBase = 0x20 + segIdx * 32
                var segFlags: UInt64 = 0
                for b in 0..<8 {
                    segFlags |= UInt64(bytes[segBase + b]) << (b * 8)
                }
                if (segFlags & selfSegFlagEncrypted) != 0 {
                    return .encryptedRetailSelfDetected
                }
            }

            // Verify embedded ELF64 header right after the FSELF segment table (e.g. offset 0x120 for 8 segments)
            let embeddedMagic = Array(bytes[elfOffset..<(elfOffset + 4)])
            guard embeddedMagic == elfMagic else {
                return .encryptedRetailSelfDetected
            }

            return .ready(ebootSizeMB: sizeMB, containerFormat: "FSELF v1.09 Desencriptado")
        }

        return .invalidBinaryFormat
    }
}
