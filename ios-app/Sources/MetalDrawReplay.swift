import Metal
import QuartzCore
import SwiftUI

private enum MetalDrawReplay {
    static let width = 1920
    static let height = 1080
    static let lutWidth = 1025

    struct Failure: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    private final class PresentationReceipt {
        private let lock = NSLock()
        private let signal = DispatchSemaphore(value: 0)
        private var time: CFTimeInterval?

        func receive(_ presentedTime: CFTimeInterval) {
            lock.lock()
            time = presentedTime
            lock.unlock()
            signal.signal()
        }

        func wait() -> CFTimeInterval? {
            guard signal.wait(timeout: .now() + 8) == .success else { return nil }
            lock.lock()
            defer { lock.unlock() }
            return time
        }
    }

    static func run(layer: CAMetalLayer, documents: URL) -> String {
        let logURL = documents.appendingPathComponent("DiagnosticoMetal.log")
        do {
            try Data("Build 1990 | replay isolado do Windows\n".utf8).write(to: logURL, options: .atomic)
            let log = try FileHandle(forWritingTo: logURL)
            defer { try? log.close() }
            try log.seekToEnd()
            func record(_ message: String) {
                try? log.write(contentsOf: Data((message + "\n").utf8))
            }
            do {
                try draw(layer: layer, directory: documents.appendingPathComponent("DiagnosticoMetal"), record: record)
                return "Desenho e apresentação confirmados. Envie DiagnosticoMetal.log."
            } catch {
                record("Falha | \(error.localizedDescription)")
                return error.localizedDescription
            }
        } catch {
            return "Não foi possível gravar DiagnosticoMetal.log."
        }
    }

    private static func draw(layer: CAMetalLayer, directory: URL, record: (String) -> Void) throws {
        func load(_ name: String, size: Int) throws -> Data {
            let url = directory.appendingPathComponent(name)
            guard let data = try? Data(contentsOf: url, options: .mappedIfSafe), data.count == size else {
                throw Failure(message: "Arquivo ausente ou incompleto em DiagnosticoMetal: \(name).")
            }
            return data
        }
        func source(_ name: String) throws -> String {
            let url = directory.appendingPathComponent(name)
            guard let text = try? String(contentsOf: url, encoding: .utf8), text.utf8.count <= 65536 else {
                throw Failure(message: "Shader ausente ou inválido em DiagnosticoMetal: \(name).")
            }
            return text
        }
        guard let device = layer.device, let queue = device.makeCommandQueue() else {
            throw Failure(message: "Metal indisponível.")
        }
        let rowBytes = width * 4
        let sceneBytes = try load("scene.bgra", size: rowBytes * height)
        let lookupBytes = try load("lookup.f32", size: lutWidth * 3 * 4)
        let constants = try load("shader-push.bin", size: 128)
        let vertexLibrary = try device.makeLibrary(source: source("vertex.metal"), options: nil)
        let pixelLibrary = try device.makeLibrary(source: source("pixel.metal"), options: nil)
        let pipelineDescriptor = MTLRenderPipelineDescriptor()
        pipelineDescriptor.vertexFunction = vertexLibrary.makeFunction(name: "main0")
        pipelineDescriptor.fragmentFunction = pixelLibrary.makeFunction(name: "main0")
        pipelineDescriptor.colorAttachments[0].pixelFormat = .bgra8Unorm
        let pipeline = try device.makeRenderPipelineState(descriptor: pipelineDescriptor)
        record("Metal | shaders compilados | GPU=\(device.name)")

        let sceneDescriptor = MTLTextureDescriptor.texture2DDescriptor(
            pixelFormat: .bgra8Unorm, width: width, height: height, mipmapped: false)
        sceneDescriptor.storageMode = .shared
        sceneDescriptor.usage = .shaderRead
        let lookupDescriptor = MTLTextureDescriptor.texture2DDescriptor(
            pixelFormat: .r32Float, width: lutWidth, height: 1, mipmapped: false)
        lookupDescriptor.textureType = .type2DArray
        lookupDescriptor.arrayLength = 3
        lookupDescriptor.storageMode = .shared
        lookupDescriptor.usage = .shaderRead
        let targetDescriptor = MTLTextureDescriptor.texture2DDescriptor(
            pixelFormat: .bgra8Unorm, width: width, height: height, mipmapped: false)
        targetDescriptor.storageMode = .private
        targetDescriptor.usage = .renderTarget
        let samplerDescriptor = MTLSamplerDescriptor()
        samplerDescriptor.sAddressMode = .clampToEdge
        samplerDescriptor.tAddressMode = .repeat
        samplerDescriptor.minFilter = .linear
        samplerDescriptor.magFilter = .linear
        let indices: [UInt16] = [0, 1, 2, 2, 1, 3]
        let indexBuffer = indices.withUnsafeBytes { bytes in
            device.makeBuffer(bytes: bytes.baseAddress!, length: bytes.count, options: .storageModeShared)
        }
        guard let scene = device.makeTexture(descriptor: sceneDescriptor),
              let lookup = device.makeTexture(descriptor: lookupDescriptor),
              let target = device.makeTexture(descriptor: targetDescriptor),
              let sampler = device.makeSamplerState(descriptor: samplerDescriptor),
              let indexBuffer,
              let readback = device.makeBuffer(length: rowBytes * height, options: .storageModeShared),
              let draw = queue.makeCommandBuffer() else {
            throw Failure(message: "Falha ao alocar recursos do desenho.")
        }
        let size = MTLSize(width: width, height: height, depth: 1)
        let origin = MTLOrigin(x: 0, y: 0, z: 0)
        sceneBytes.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            scene.replace(region: MTLRegion(origin: origin, size: size), mipmapLevel: 0,
                          withBytes: bytes.baseAddress!, bytesPerRow: rowBytes)
        }
        lookupBytes.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            let sliceBytes = lutWidth * 4
            for slice in 0..<3 {
                lookup.replace(region: MTLRegionMake2D(0, 0, lutWidth, 1), mipmapLevel: 0, slice: slice,
                               withBytes: bytes.baseAddress!.advanced(by: slice * sliceBytes),
                               bytesPerRow: sliceBytes, bytesPerImage: sliceBytes)
            }
        }

        let pass = MTLRenderPassDescriptor()
        pass.colorAttachments[0].texture = target
        pass.colorAttachments[0].loadAction = .clear
        pass.colorAttachments[0].storeAction = .store
        pass.colorAttachments[0].clearColor = MTLClearColor(red: 1, green: 0, blue: 1, alpha: 1)
        guard let encoder = draw.makeRenderCommandEncoder(descriptor: pass) else {
            throw Failure(message: "Falha ao iniciar o desenho.")
        }
        encoder.setRenderPipelineState(pipeline)
        encoder.setViewport(MTLViewport(originX: 0, originY: 0, width: 16384, height: 16384, znear: 0, zfar: 1))
        encoder.setScissorRect(MTLScissorRect(x: 0, y: 0, width: width, height: height))
        constants.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            encoder.setVertexBytes(bytes.baseAddress!, length: bytes.count, index: 0)
            encoder.setFragmentBytes(bytes.baseAddress!, length: bytes.count, index: 0)
        }
        encoder.setFragmentTexture(scene, index: 0)
        encoder.setFragmentTexture(lookup, index: 1)
        encoder.setFragmentSamplerState(sampler, index: 0)
        // This captured procedural vertex shader yields the fourth corner at vertex ID 3.
        encoder.drawIndexedPrimitives(type: .triangle, indexCount: indices.count, indexType: .uint16,
                                      indexBuffer: indexBuffer, indexBufferOffset: 0)
        encoder.endEncoding()
        guard let copy = draw.makeBlitCommandEncoder() else {
            throw Failure(message: "Falha ao preparar a leitura do destino.")
        }
        copy.copy(from: target, sourceSlice: 0, sourceLevel: 0, sourceOrigin: origin, sourceSize: size,
                  to: readback, destinationOffset: 0, destinationBytesPerRow: rowBytes,
                  destinationBytesPerImage: rowBytes * height)
        copy.endEncoding()
        draw.commit()
        draw.waitUntilCompleted()
        guard draw.status == .completed else {
            throw draw.error ?? Failure(message: "O comando de desenho falhou.")
        }
        let pixels = readback.contents().bindMemory(to: UInt32.self, capacity: width * height)
        let differences = UnsafeBufferPointer(start: pixels, count: width * height).reduce(into: 0) {
            if $1 != 0 { $0 += 1 }
        }
        record("Metal | desenho concluido | pixels=\(width * height) | divergencias=\(differences)")
        guard differences == 0 else {
            throw Failure(message: "A leitura do Metal divergiu da referência do Windows.")
        }

        let receipt = try autoreleasepool {
            try schedulePresentation(of: target, on: layer, queue: queue)
        }
        record("Metal | drawable enviado na transacao | marcador=contorno verde")
        guard let time = receipt.wait() else {
            throw Failure(message: "Desenho validado. Callback ausente em 8 segundos. Informe se viu o contorno verde.")
        }
        record("Metal | callback recebido | presentedTime=\(time)")
        guard time > 0 else {
            throw Failure(message: "Desenho validado. O callback veio sem horário de apresentação.")
        }
        record("Metal | quadro apresentado | 1920x1080")
    }

    private static func schedulePresentation(of target: MTLTexture, on layer: CAMetalLayer,
                                             queue: MTLCommandQueue) throws -> PresentationReceipt {
        guard let drawable = layer.nextDrawable(),
              drawable.texture.width == width, drawable.texture.height == height,
              let commands = queue.makeCommandBuffer() else {
            throw Failure(message: "Desenho validado, mas o drawable não está disponível.")
        }

        // Mark only the presentation drawable. The offscreen game pixels were already verified.
        let pass = MTLRenderPassDescriptor()
        pass.colorAttachments[0].texture = drawable.texture
        pass.colorAttachments[0].loadAction = .clear
        pass.colorAttachments[0].storeAction = .store
        pass.colorAttachments[0].clearColor = MTLClearColor(red: 0.0, green: 1.0, blue: 0.2, alpha: 1)
        guard let marker = commands.makeRenderCommandEncoder(descriptor: pass) else {
            throw Failure(message: "Falha ao marcar o drawable.")
        }
        marker.endEncoding()
        guard let blit = commands.makeBlitCommandEncoder() else {
            throw Failure(message: "Falha ao copiar o desenho para o drawable.")
        }
        let border = 48
        let inset = MTLOrigin(x: border, y: border, z: 0)
        let extent = MTLSize(width: width - 2 * border, height: height - 2 * border, depth: 1)
        blit.copy(from: target, sourceSlice: 0, sourceLevel: 0, sourceOrigin: inset, sourceSize: extent,
                  to: drawable.texture, destinationSlice: 0, destinationLevel: 0, destinationOrigin: inset)
        blit.endEncoding()

        let receipt = PresentationReceipt()
        drawable.addPresentedHandler { presented in
            receipt.receive(presented.presentedTime)
        }
        commands.commit()
        commands.waitUntilScheduled()
        if commands.status == .error {
            throw commands.error ?? Failure(message: "Falha ao agendar o drawable.")
        }
        DispatchQueue.main.sync {
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            drawable.present()
            CATransaction.commit()
        }
        commands.waitUntilCompleted()
        guard commands.status == .completed else {
            throw commands.error ?? Failure(message: "Falha no comando de apresentação.")
        }
        return receipt
    }
}

private struct MetalDrawReplaySurface: UIViewRepresentable {
    let finished: @MainActor (String) -> Void

    final class Surface: UIView {
        override class var layerClass: AnyClass { CAMetalLayer.self }
        var begin: ((CAMetalLayer) -> Void)?

        override func didMoveToWindow() {
            super.didMoveToWindow()
            setNeedsLayout()
        }

        override func layoutSubviews() {
            super.layoutSubviews()
            guard window != nil, !bounds.isEmpty, let begin else { return }
            self.begin = nil
            begin(layer as! CAMetalLayer)
        }
    }

    func makeUIView(context: Context) -> Surface {
        let surface = Surface()
        surface.begin = { layer in
            layer.device = MTLCreateSystemDefaultDevice()
            layer.pixelFormat = .bgra8Unorm
            layer.framebufferOnly = false
            layer.presentsWithTransaction = true
            layer.isOpaque = true
            layer.drawableSize = CGSize(width: MetalDrawReplay.width, height: MetalDrawReplay.height)
            let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            Task { @MainActor in
                let message = await Task.detached(priority: .userInitiated) {
                    MetalDrawReplay.run(layer: layer, documents: documents)
                }.value
                finished(message)
            }
        }
        return surface
    }

    func updateUIView(_ uiView: Surface, context: Context) {}
}

struct MetalDrawReplayView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var status: String?

    var body: some View {
        ZStack(alignment: .bottom) {
            Color.black.ignoresSafeArea()
            MetalDrawReplaySurface { status = $0 }
                .aspectRatio(16.0 / 9.0, contentMode: .fit)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            VStack {
                Text(status ?? "Executando reprodução no Metal…")
                    .multilineTextAlignment(.center)
                Button("Fechar") { dismiss() }
                    .disabled(status == nil)
            }
            .padding()
            .foregroundStyle(.white)
            .background(.black.opacity(0.8), in: RoundedRectangle(cornerRadius: 12))
            .padding()
        }
    }
}
