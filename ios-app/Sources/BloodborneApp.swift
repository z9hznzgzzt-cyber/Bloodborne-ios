import SwiftUI
import QuartzCore

/// Graphics presets calibrated for iPhone Air (A19 Pro — 12 GB LPDDR5X, 2736×1260 120Hz ProMotion OLED, 19.5:9)
public enum HunterGraphicsPreset: String, CaseIterable, Identifiable {
    case airLow30         = "Air Baixa Resolução · 30 FPS"
    case airBalanced40    = "Air Balanced 40 FPS (ProMotion 120Hz)"
    case airPerformance60 = "Air Performance 60 FPS"
    case airQuality30     = "Air Quality 30 FPS"
    case classic1080p     = "16:9 Clássico 1080p"

    public var id: String { rawValue }

    public var internalWidth: UInt32 {
        switch self {
        case .airLow30: return 1280
        case .airBalanced40:    return 1482
        case .airPerformance60: return 1280
        case .airQuality30:     return 1920
        case .classic1080p:     return 1280
        }
    }

    public var internalHeight: UInt32 {
        switch self {
        case .airLow30: return 590
        case .airBalanced40:    return 684
        case .airPerformance60: return 590
        case .airQuality30:     return 884
        case .classic1080p:     return 720
        }
    }

    public var outputWidth: UInt32 {
        switch self {
        case .airLow30, .airBalanced40, .airPerformance60, .airQuality30:
            return 2736
        case .classic1080p:
            return 1920
        }
    }

    public var outputHeight: UInt32 {
        switch self {
        case .airLow30, .airBalanced40, .airPerformance60, .airQuality30:
            return 1260
        case .classic1080p:
            return 1080
        }
    }

    public var targetFPS: UInt32 {
        switch self {
        case .airLow30: return 30
        case .airBalanced40:    return 40 // Exact 3-refresh divisor on 120Hz ProMotion (25.0 ms pacing)
        case .airPerformance60: return 60
        case .airQuality30:     return 30
        case .classic1080p:     return 30
        }
    }

    public var resolutionSummary: String {
        "\(internalWidth)×\(internalHeight) → \(outputWidth)×\(outputHeight)"
    }
}

@MainActor
final class RuntimeTelemetryMonitor: NSObject, ObservableObject {
    @Published var measuredFPS: Double = 40.0
    @Published var committedRAMGB: Double = 0.0
    @Published var jetsamBudgetGB: Double = 0.0
    @Published var aotRegisteredFuncs: UInt64 = 0

    private var displayLink: CADisplayLink?
    private var lastSampleTimestamp: CFTimeInterval = 0
    private var frameCounter: Int = 0

    func start(targetFPS: UInt32) {
        stop()
        measuredFPS = Double(targetFPS)
        let link = CADisplayLink(target: self, selector: #selector(onDisplayLinkTick(_:)))
        if #available(iOS 15.0, *) {
            // Works with CADisableMinimumFrameDurationOnPhone=true in Info.plist for 40Hz/60Hz/120Hz ProMotion
            link.preferredFrameRateRange = CAFrameRateRange(
                minimum: 30,
                maximum: 120,
                preferred: Float(targetFPS)
            )
        }
        link.add(to: .main, forMode: .common)
        displayLink = link
        refreshMemoryStats()
    }

    func stop() {
        displayLink?.invalidate()
        displayLink = nil
        lastSampleTimestamp = 0
        frameCounter = 0
    }

    @objc private func onDisplayLinkTick(_ link: CADisplayLink) {
        if lastSampleTimestamp == 0 {
            lastSampleTimestamp = link.timestamp
            return
        }
        frameCounter += 1
        let elapsed = link.timestamp - lastSampleTimestamp
        if elapsed >= 0.5 {
            measuredFPS = Double(frameCounter) / elapsed
            frameCounter = 0
            lastSampleTimestamp = link.timestamp
            refreshMemoryStats()
        }
    }

    private func refreshMemoryStats() {
        var stats = bbios_memory_stats_t()
        bbios_memory_get_stats(&stats)
        let usedBytes = stats.direct_committed_bytes + stats.flexible_committed_bytes
        committedRAMGB = Double(usedBytes) / 1_073_741_824.0
        jetsamBudgetGB = Double(stats.jetsam_safe_budget_bytes) / 1_073_741_824.0

        var aotStats = bbios_aot_telemetry_t()
        bbios_cpu_get_telemetry(&aotStats)
        aotRegisteredFuncs = aotStats.aot_registered_funcs
    }
}

final class MetalHostUIView: UIView {
    override class var layerClass: AnyClass {
        CAMetalLayer.self
    }

    var metalLayer: CAMetalLayer {
        layer as! CAMetalLayer
    }
}

struct MetalViewportRepresentable: UIViewRepresentable {
    let preset: HunterGraphicsPreset
    let enableMetalFX: Bool

    func makeUIView(context: Context) -> MetalHostUIView {
        let view = MetalHostUIView()
        view.contentScaleFactor = UIScreen.main.nativeScale

        var cfg = bbios_gpu_config_t(
            internal_width: preset.internalWidth,
            internal_height: preset.internalHeight,
            output_width: preset.outputWidth,
            output_height: preset.outputHeight,
            target_fps: preset.targetFPS,
            enable_metalfx: enableMetalFX,
            strict_nan_cleanup: true // Preserves windows-v1.9.8.6 NaN/Inf shader fix
        )
        let rawLayer = Unmanaged.passUnretained(view.metalLayer).toOpaque()
        _ = bbios_gpu_init_with_metal_layer(rawLayer, &cfg)
        return view
    }

    func updateUIView(_ uiView: MetalHostUIView, context: Context) {
        let bounds = uiView.bounds
        let scale = uiView.contentScaleFactor
        if bounds.width > 0 && bounds.height > 0 {
            bbios_gpu_resize(UInt32(bounds.width * scale), UInt32(bounds.height * scale))
        }
    }
}

struct ZeroJITBadgeView: View {
    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "bolt.shield.fill")
                .foregroundColor(.mint)
            VStack(alignment: .leading, spacing: 2) {
                Text("100% AOT Estático — Sem JIT")
                    .font(.subheadline.weight(.bold))
                    .foregroundColor(.primary)
                Text("ABI v1 Nativa ARM64 • Sideload direto no iPhone Air (A19 Pro) sem StikJIT/Debugger")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            Spacer()
        }
        .padding(.vertical, 4)
    }
}

struct CompactTelemetryPillView: View {
    @ObservedObject var telemetry: RuntimeTelemetryMonitor
    let preset: HunterGraphicsPreset

    var body: some View {
        HStack(spacing: 10) {
            Text(String(format: "%.0f/%d FPS", telemetry.measuredFPS, preset.targetFPS))
                .foregroundColor(.green)
            Text("•")
                .foregroundColor(.white.opacity(0.4))
            Text(String(format: "Jetsam %.2f/%.1f GB", telemetry.committedRAMGB, telemetry.jetsamBudgetGB))
                .foregroundColor(.cyan)
            Text("•")
                .foregroundColor(.white.opacity(0.4))
            Text(
                telemetry.aotRegisteredFuncs > 0
                    ? "100% AOT (\(telemetry.aotRegisteredFuncs) fn)"
                    : "100% AOT Estático"
            )
                .foregroundColor(.mint)
        }
        .font(.system(size: 10, weight: .semibold, design: .monospaced))
        .padding(.horizontal, 12)
        .padding(.vertical, 5)
        .background(Capsule().fill(Color.black.opacity(0.62)))
        .overlay(Capsule().stroke(Color.white.opacity(0.22), lineWidth: 0.8))
    }
}

@main
struct BloodborneApp: App {
    @State private var diagnostics = GameDumpValidator.inspectEnvironment()
    @State private var isBootingGame = false
    @State private var isGuestRunning = false
    @State private var needsRelaunch = false
    @State private var bootError: String?
    @State private var selectedPreset: HunterGraphicsPreset = .airLow30
    @State private var enableMetalFX = false
    @State private var showTelemetryPill = false
    @State private var showMetalReplay = false
    @StateObject private var inputManager = HunterInputManager()
    @StateObject private var telemetryMonitor = RuntimeTelemetryMonitor()

    var body: some Scene {
        WindowGroup {
            if isBootingGame {
                ZStack(alignment: .top) {
                    MetalViewportRepresentable(preset: selectedPreset, enableMetalFX: enableMetalFX)
                        .ignoresSafeArea()

                    if showTelemetryPill {
                        CompactTelemetryPillView(telemetry: telemetryMonitor, preset: selectedPreset)
                            .padding(.top, 6)
                            .allowsHitTesting(false)
                    }

                    if inputManager.showTouchOverlay {
                        HunterTouchOverlayView(input: inputManager)
                    }
                }
                .statusBarHidden(true)
                .onAppear {
                    telemetryMonitor.start(targetFPS: selectedPreset.targetFPS)
                }
                .onDisappear {
                    telemetryMonitor.stop()
                }
                .task {
                    await runGuest()
                }
            } else {
                launcherView
                    .fullScreenCover(isPresented: $showMetalReplay) {
                        MetalDrawReplayView()
                    }
            }
        }
    }

    @MainActor
    private func runGuest() async {
        guard !isGuestRunning, !needsRelaunch else { return }
        isGuestRunning = true
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].path
        let pools = diagnostics.memoryTier.recommendedOrbisPools
        let status = await Task.detached(priority: .userInitiated) {
            documents.withCString { path in
                bbios_guest_boot_run(path, pools.directBytes, pools.flexibleBytes)
            }
        }.value
        isGuestRunning = false
        needsRelaunch = status == 0 || status == 5 || status == 6
        switch status {
        case 0: bootError = "O jogo encerrou. Reabra o app para iniciar outra sessão."
        case 1: bootError = "Falha ao preparar a memória do jogo."
        case 2: bootError = "Falha ao carregar eboot.bin."
        case 3: bootError = "Falha ao aplicar as realocações de eboot.bin."
        case 4: bootError = "Falha ao preparar a pilha inicial."
        case 7: bootError = "Não foi possível gravar Diagnostico.log no app Arquivos."
        case 8: bootError = "Faltam arquivos do jogo. Copie a pasta games inteira e atualize a verificação."
        default: bootError = "A execução Zero-JIT foi interrompida. Consulte o log e reabra o app."
        }
        isBootingGame = false
    }

    private var canStartGuest: Bool {
        if case .ready = diagnostics.dumpState {
            return !needsRelaunch && !isGuestRunning
        }
        return false
    }

    private var launcherView: some View {
        NavigationStack {
            List {
                Section("Validação Metal") {
                    Button("Testar desenho no Metal") {
                        showMetalReplay = true
                    }
                    Text("Reproduz a captura do Windows. Copie a pasta DiagnosticoMetal para os documentos do app.")
                        .font(.caption)
                }
                Section("Execução Nativa ARM64 (Zero-JIT)") {
                    ZeroJITBadgeView()
                }

                Section("Diagnóstico — iPhone Air / Apple Silicon (Base v1.9.8.6)") {
                    LabeledContent("Perfil de Memória", value: diagnostics.memoryTier.rawValue)
                    LabeledContent("RAM Física", value: String(format: "%.1f GB", diagnostics.physicalRAMGB))
                    LabeledContent("Orçamento Jetsam Seguro", value: String(format: "%.2f GB", diagnostics.availableJetsamGB))
                    LabeledContent(
                        "Pools Orbis (Direct + Flex)",
                        value: String(format: "%.2f GB + %.2f GB", diagnostics.directPoolTargetGB, diagnostics.flexiblePoolTargetGB)
                    )
                    LabeledContent(
                        "Increased Memory Limit",
                        value: diagnostics.hasIncreasedMemoryEntitlement ? "Ativo (Sideload OK)" : "Ausente (Risco Jetsam)"
                    )
                    LabeledContent(
                        "Modo CPU (x86_64 -> ARM64)",
                        value: "100% AOT Estático — Sem JIT"
                    )
                    LabeledContent(
                        "Entrada Ativa",
                        value: inputManager.connectedControllerName ?? "Dual Analog Touch Overlay"
                    )
                }

                Section("Arquivos do Jogo (CUSA03173 v1.09)") {
                    Text("Em Arquivos › No Meu iPhone › Bloodborne iOS, copie a pasta games inteira. Deixe eboot.bin e sce_sys dentro dela e preserve as demais pastas do jogo.")
                        .font(.caption)
                    switch diagnostics.dumpState {
                    case .ready(let sizeMB, let containerFormat):
                        Label(
                            String(format: "Pasta %@ reconhecida · eboot.bin %@ (%.1f MB)",
                                   diagnostics.gameFolderName, containerFormat, sizeMB),
                            systemImage: "checkmark.seal.fill"
                        )
                        .foregroundColor(.green)
                    case .encryptedRetailSelfDetected:
                        Label(
                            "eboot.bin encriptado de varejo (PS4 Retail SELF com segmentos cifrados). Use um dump FSELF v1.09 desencriptado ou ELF64 puro.",
                            systemImage: "xmark.octagon.fill"
                        )
                        .foregroundColor(.red)
                    case .missingEboot(let path), .missingFolder(let path):
                        VStack(alignment: .leading, spacing: 6) {
                            Label("Dump não encontrado", systemImage: "folder.badge.questionmark")
                                .foregroundColor(.orange)
                            Text("Falta no local esperado:\n\(path)")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    case .missingGameMetadata(let path):
                        Label("Pasta do jogo incompleta. Falta:\n\(path)", systemImage: "folder.badge.questionmark")
                            .foregroundStyle(.orange)
                    case .invalidBinaryFormat:
                        Label("Formato binário inválido em eboot.bin", systemImage: "exclamationmark.triangle.fill")
                            .foregroundColor(.red)
                    }
                }

                Section("Gráficos — iPhone Air (2736×1260 ProMotion 120Hz)") {
                    Picker("Preset Gráfico", selection: $selectedPreset) {
                        ForEach(HunterGraphicsPreset.allCases) { preset in
                            VStack(alignment: .leading) {
                                Text(preset.rawValue)
                                Text(preset.resolutionSummary)
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                            .tag(preset)
                        }
                    }

                    LabeledContent("Escala MetalFX", value: selectedPreset.resolutionSummary)
                    Toggle("MetalFX Temporal Upscaling", isOn: $enableMetalFX)
                    Toggle("Pílula Compacta de Telemetria (FPS / Jetsam / AOT)", isOn: $showTelemetryPill)
                }

                Section("Controles Touch & DualSense / MFi") {
                    Toggle("Exibir Controles Touch na Tela", isOn: $inputManager.showTouchOverlay)
                    HStack {
                        Text(String(format: "Opacidade do HUD (%d%%)", Int((inputManager.overlayOpacity * 100).rounded())))
                        Spacer()
                        Slider(value: $inputManager.overlayOpacity, in: 0.20...1.00, step: 0.05)
                            .frame(width: 150)
                    }
                }

                Section {
                    Button("Atualizar Verificação de Arquivos") {
                        diagnostics = GameDumpValidator.inspectEnvironment()
                    }
                    Button("Iniciar Runtime Bloodborne iOS (Zero-JIT AOT)") {
                        bootError = nil
                        isBootingGame = true
                    }
                    .disabled(!canStartGuest)
                    if let bootError {
                        Text(bootError)
                            .foregroundStyle(.red)
                    }
                    let log = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
                        .appendingPathComponent("Diagnostico.log")
                    if FileManager.default.fileExists(atPath: log.path) {
                        ShareLink("Compartilhar diagnóstico", item: log)
                    }
                }
            }
            .navigationTitle("Bloodborne iOS Port")
        }
    }
}
