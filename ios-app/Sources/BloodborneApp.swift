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
        // Works with CADisableMinimumFrameDurationOnPhone=true in Info.plist for 40Hz/60Hz/120Hz ProMotion
        link.preferredFrameRateRange = CAFrameRateRange(
            minimum: 30,
            maximum: 120,
            preferred: Float(targetFPS)
        )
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
        view.contentScaleFactor = view.window?.windowScene?.screen.nativeScale ?? 3.0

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
        let scale = uiView.window?.windowScene?.screen.nativeScale ?? 3.0
        if uiView.contentScaleFactor != scale {
            uiView.contentScaleFactor = scale
        }
        let bounds = uiView.bounds
        if bounds.width > 0 && bounds.height > 0 {
            bbios_gpu_resize(UInt32(bounds.width * scale), UInt32(bounds.height * scale))
        }
    }

    static func dismantleUIView(_ uiView: MetalHostUIView, coordinator: ()) {
        bbios_gpu_shutdown()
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

struct LiveBootLogOverlayView: View {
    private static let tailReadBytes: UInt64 = 24 * 1024

    private struct LogTailSnapshot: Sendable {
        let recentLines: [String]
        let fileSize: UInt64
        let hasHeartbeat: Bool
        let coloredDrawDetected: Bool
        let progressSignature: String
        let lastLineIsNonCached: Bool
    }

    @State private var lines: [String] = ["Iniciando Bloodborne..."]
    @State private var isExpanded = true
    @State private var elapsedSeconds = 0
    @State private var startDate = Date()
    @State private var lastProgressSignature = ""
    @State private var lastFileSize: UInt64 = 0
    @State private var lastProgressDate = Date()
    @State private var readyToCloseHint = false
    @State private var coloredDrawDetected = false

    private static func readLogTail(from url: URL) -> LogTailSnapshot? {
        guard let handle = try? FileHandle(forReadingFrom: url) else {
            return nil
        }
        defer { try? handle.close() }

        guard let fileSize = try? handle.seekToEnd(), fileSize > 0 else {
            return nil
        }

        let startOffset: UInt64 = fileSize > tailReadBytes ? (fileSize - tailReadBytes) : 0
        guard (try? handle.seek(toFileOffset: startOffset)) != nil,
              let data = try? handle.readToEnd(),
              !data.isEmpty else {
            return nil
        }

        var text = String(decoding: data, as: UTF8.self)
        if startOffset > 0, let firstNewline = text.firstIndex(of: "\n") {
            text = String(text[text.index(after: firstNewline)...])
        }

        let tailLines = text.split(whereSeparator: \.isNewline).map(String.init)
        guard !tailLines.isEmpty else {
            return nil
        }

        let nonCachedLines = tailLines.filter { !$0.contains("(cached)") }
        let hasHeartbeat = tailLines.contains { $0.contains("Heartbeat") }
        let hasColoredDraw = tailLines.contains {
            ($0.contains("draw nao-fullscreen") && !$0.contains("PS=9837d1c8") && !$0.contains("PS=00000000")) ||
            ($0.contains("varied_px=") && !$0.contains("varied_px=0"))
        }
        let progressSignature = nonCachedLines.suffix(3).joined(separator: "\n")
        let lastLineIsNonCached = !(tailLines.last?.contains("(cached)") ?? true)

        return LogTailSnapshot(
            recentLines: Array(tailLines.suffix(6)),
            fileSize: fileSize,
            hasHeartbeat: hasHeartbeat,
            coloredDrawDetected: hasColoredDraw,
            progressSignature: progressSignature,
            lastLineIsNonCached: lastLineIsNonCached
        )
    }

    private func lineColor(for line: String) -> Color {
        if line.contains("draw nao-fullscreen") && !line.contains("PS=9837d1c8") && !line.contains("PS=00000000") {
            return .green
        }
        if line.contains("varied_px=") && !line.contains("varied_px=0") {
            return .green
        }
        if line.contains("ENOENT") || line.contains("stopped") || line.contains("excecao") || line.contains("falha") {
            return .orange
        }
        if line.contains("sceKernelOpen | OK") || line.contains("sceNpTrophy") || line.contains("scePlayGo") {
            return .cyan
        }
        if line.contains("Heartbeat") {
            return .yellow
        }
        return .white.opacity(0.85)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                if readyToCloseHint {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundColor(.green)
                        .font(.system(size: 13))
                } else {
                    ProgressView()
                        .progressViewStyle(.circular)
                        .tint(.mint)
                        .scaleEffect(0.75)
                }
                Text(readyToCloseHint ? "Log pronto · \(elapsedSeconds)s" : "Carregando · \(elapsedSeconds)s")
                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                    .foregroundColor(readyToCloseHint ? .green : .mint)
                Spacer()
                Button(isExpanded ? "Ocultar" : "Log") {
                    isExpanded.toggle()
                }
                .font(.system(size: 11, weight: .semibold))
                .foregroundColor(.white)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(Capsule().fill(Color.white.opacity(0.18)))
            }

            if coloredDrawDetected {
                Text("★ Novo draw colorido detectado — aguarde alguns segundos!")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundColor(.green)
            } else if readyToCloseHint {
                Text("✓ Sem novos eventos há 30s — já pode fechar e compartilhar Diagnostico.log")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundColor(.green)
            }

            if isExpanded {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.system(size: 9.5, weight: .regular, design: .monospaced))
                            .foregroundColor(lineColor(for: line))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color.black.opacity(0.76)))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(readyToCloseHint ? Color.green.opacity(0.55) : Color.white.opacity(0.2), lineWidth: 0.9)
        )
        .padding(.horizontal, 12)
        .padding(.top, 8)
        .task {
            let now = Date()
            startDate = now
            lastProgressDate = now
            let logURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("Diagnostico.log")
            while !Task.isCancelled {
                let current = Date()
                elapsedSeconds = max(0, Int(current.timeIntervalSince(startDate)))
                let snapshot = await Task.detached(priority: .utility) {
                    Self.readLogTail(from: logURL)
                }.value
                if let snapshot {
                    lines = snapshot.recentLines
                    if snapshot.coloredDrawDetected {
                        coloredDrawDetected = true
                    }
                    let signatureChanged = !snapshot.progressSignature.isEmpty &&
                        snapshot.progressSignature != lastProgressSignature
                    let grewWithNonCached = snapshot.fileSize > lastFileSize && snapshot.lastLineIsNonCached
                    lastFileSize = snapshot.fileSize
                    if signatureChanged || grewWithNonCached {
                        lastProgressSignature = snapshot.progressSignature
                        lastProgressDate = current
                        readyToCloseHint = false
                    } else if elapsedSeconds >= 45 && snapshot.hasHeartbeat && current.timeIntervalSince(lastProgressDate) >= 30 {
                        readyToCloseHint = true
                    }
                }
                try? await Task.sleep(nanoseconds: 500_000_000)
            }
        }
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
    @State private var showSettingsSheet = false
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

                    LiveBootLogOverlayView()
                        .padding(.top, showTelemetryPill ? 34 : 6)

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
        ZStack {
            LinearGradient(
                colors: [Color(red: 0.08, green: 0.05, blue: 0.06), Color.black],
                startPoint: .top,
                endPoint: .bottom
            )
            .ignoresSafeArea()

            VStack(spacing: 22) {
                Spacer()

                VStack(spacing: 8) {
                    Text("BLOODBORNE")
                        .font(.system(size: 34, weight: .bold, design: .serif))
                        .tracking(4)
                        .foregroundColor(.white)
                    Text("CUSA03173 · v1.09 · Apple Silicon")
                        .font(.caption.monospaced())
                        .foregroundColor(.white.opacity(0.65))
                    ZeroJITBadgeView()
                        .padding(.horizontal, 14)
                        .padding(.vertical, 6)
                        .background(RoundedRectangle(cornerRadius: 10).fill(Color.white.opacity(0.07)))
                        .padding(.top, 6)
                }

                VStack(alignment: .leading, spacing: 10) {
                    switch diagnostics.dumpState {
                    case .ready(let sizeMB, let containerFormat):
                        Label(
                            String(format: "Arquivos OK · %@ · eboot.bin %@ (%.1f MB)",
                                   diagnostics.gameFolderName, containerFormat, sizeMB),
                            systemImage: "checkmark.seal.fill"
                        )
                        .font(.footnote.weight(.semibold))
                        .foregroundColor(.green)
                    case .encryptedRetailSelfDetected:
                        Label(
                            "eboot.bin encriptado de varejo (PS4 Retail SELF). Use um dump FSELF v1.09 desencriptado ou ELF64.",
                            systemImage: "xmark.octagon.fill"
                        )
                        .font(.footnote)
                        .foregroundColor(.red)
                    case .missingEboot(let path), .missingFolder(let path):
                        VStack(alignment: .leading, spacing: 4) {
                            Label("Dump não encontrado", systemImage: "folder.badge.questionmark")
                                .font(.footnote.weight(.semibold))
                                .foregroundColor(.orange)
                            Text("Copie a pasta games (com eboot.bin e sce_sys) para:\n\(path)")
                                .font(.caption2)
                                .foregroundColor(.white.opacity(0.65))
                        }
                    case .missingGameMetadata(let path):
                        Label("Pasta incompleta. Falta:\n\(path)", systemImage: "folder.badge.questionmark")
                            .font(.footnote)
                            .foregroundColor(.orange)
                    case .invalidBinaryFormat:
                        Label("Formato binário inválido em eboot.bin", systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote)
                            .foregroundColor(.red)
                    }

                    HStack(spacing: 12) {
                        Label(selectedPreset.resolutionSummary, systemImage: "display")
                        Spacer()
                        Label(inputManager.connectedControllerName ?? "Touch HUD", systemImage: "gamecontroller.fill")
                    }
                    .font(.caption2.monospaced())
                    .foregroundColor(.white.opacity(0.65))
                }
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 14).fill(Color.white.opacity(0.07)))
                .overlay(RoundedRectangle(cornerRadius: 14).stroke(Color.white.opacity(0.14), lineWidth: 1))

                if let bootError {
                    Text(bootError)
                        .font(.footnote)
                        .foregroundColor(.red)
                        .multilineTextAlignment(.center)
                }

                Button {
                    bootError = nil
                    isBootingGame = true
                } label: {
                    Label("JOGAR", systemImage: "play.fill")
                        .font(.headline.weight(.bold))
                        .tracking(2)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                }
                .buttonStyle(.borderedProminent)
                .tint(Color(red: 0.65, green: 0.10, blue: 0.14))
                .disabled(!canStartGuest)

                HStack(spacing: 12) {
                    Button {
                        showSettingsSheet = true
                    } label: {
                        Label("Configurações", systemImage: "slider.horizontal.3")
                            .font(.footnote.weight(.semibold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                    }
                    .buttonStyle(.bordered)
                    .tint(.white)

                    Button {
                        diagnostics = GameDumpValidator.inspectEnvironment()
                    } label: {
                        Label("Revalidar", systemImage: "arrow.clockwise")
                            .font(.footnote.weight(.semibold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                    }
                    .buttonStyle(.bordered)
                    .tint(.white)

                    let log = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
                        .appendingPathComponent("Diagnostico.log")
                    if FileManager.default.fileExists(atPath: log.path) {
                        ShareLink(item: log) {
                            Label("Log", systemImage: "square.and.arrow.up")
                                .font(.footnote.weight(.semibold))
                                .padding(.horizontal, 12)
                                .padding(.vertical, 10)
                        }
                        .buttonStyle(.bordered)
                        .tint(.mint)
                    }
                }

                Spacer()
            }
            .padding(.horizontal, 24)
        }
        .preferredColorScheme(.dark)
        .sheet(isPresented: $showSettingsSheet) {
            settingsSheet
        }
    }

    private var settingsSheet: some View {
        NavigationStack {
            List {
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

                Section("Sistema") {
                    LabeledContent("Dispositivo", value: diagnostics.memoryTier.rawValue)
                    LabeledContent("RAM / Jetsam", value: String(format: "%.1f GB / %.2f GB", diagnostics.physicalRAMGB, diagnostics.availableJetsamGB))
                    LabeledContent(
                        "Pools Orbis (Direct + Flex)",
                        value: String(format: "%.2f GB + %.2f GB", diagnostics.directPoolTargetGB, diagnostics.flexiblePoolTargetGB)
                    )
                    LabeledContent(
                        "Increased Memory Limit",
                        value: diagnostics.hasIncreasedMemoryEntitlement ? "Ativo" : "Ausente (Risco Jetsam)"
                    )
                    LabeledContent(
                        "Entrada Ativa",
                        value: inputManager.connectedControllerName ?? "Dual Analog Touch Overlay"
                    )
                }
            }
            .navigationTitle("Configurações")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Fechar") { showSettingsSheet = false }
                }
            }
        }
    }
}
