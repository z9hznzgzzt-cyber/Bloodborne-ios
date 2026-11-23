import SwiftUI
import GameController

/// Orbis `scePad` button bitmask matching PS4 DualShock 4 layout expected by Bloodborne (CUSA03173 v1.09)
public struct OrbisPadButtons: OptionSet, Equatable {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }

    public static let l3        = OrbisPadButtons(rawValue: 1 << 1)  // Sprint / Jump
    public static let r3        = OrbisPadButtons(rawValue: 1 << 2)  // Target Lock-On / Reset Camera
    public static let options   = OrbisPadButtons(rawValue: 1 << 3)  // Inventory / System Menu
    public static let dpadUp    = OrbisPadButtons(rawValue: 1 << 4)  // Blood Bullets (+5 QS)
    public static let dpadRight = OrbisPadButtons(rawValue: 1 << 5)  // Cycle Right-Hand Trick Weapon
    public static let dpadDown  = OrbisPadButtons(rawValue: 1 << 6)  // Cycle Quick Item
    public static let dpadLeft  = OrbisPadButtons(rawValue: 1 << 7)  // Cycle Left-Hand Firearm
    public static let l2        = OrbisPadButtons(rawValue: 1 << 8)  // Firearm / Visceral Parry
    public static let r2        = OrbisPadButtons(rawValue: 1 << 9)  // Heavy / Charged R2 Attack
    public static let l1        = OrbisPadButtons(rawValue: 1 << 10) // Trick Weapon Transform Attack
    public static let r1        = OrbisPadButtons(rawValue: 1 << 11) // Light Attack / Combo
    public static let triangle  = OrbisPadButtons(rawValue: 1 << 12) // Blood Vial Heal
    public static let circle    = OrbisPadButtons(rawValue: 1 << 13) // Quickstep / Dodge Roll / Run
    public static let cross     = OrbisPadButtons(rawValue: 1 << 14) // Interact / Pillage Corpse
    public static let square    = OrbisPadButtons(rawValue: 1 << 15) // Use Selected Quick Item
    public static let touchPad  = OrbisPadButtons(rawValue: 1 << 20) // Hunter Gestures / Personal Effects
}

/// Complete PS4 `ScePadData` snapshot with 8-bit unsigned Orbis axes (`0x80` = neutral center)
public struct OrbisPadSnapshot: Equatable {
    public let buttons: UInt32
    public let leftStickX: UInt8
    public let leftStickY: UInt8
    public let rightStickX: UInt8
    public let rightStickY: UInt8
    public let l2Analog: UInt8
    public let r2Analog: UInt8

    public static func encodeAxis(_ normalized: CGFloat) -> UInt8 {
        let clamped = min(max(normalized, -1.0), 1.0)
        let scaled = Int(((clamped + 1.0) * 0.5 * 255.0).rounded())
        return UInt8(min(max(scaled, 0), 255))
    }

    public static func encodeTrigger(_ normalized: Float) -> UInt8 {
        let clamped = min(max(normalized, 0.0), 1.0)
        return UInt8((clamped * 255.0).rounded())
    }
}

@MainActor
public final class HunterInputManager: ObservableObject {
    @Published public var connectedControllerName: String?
    @Published public var activeButtons: OrbisPadButtons = [] {
        didSet { pushStateToOrbisHLE() }
    }
    /// Normalized stick vectors in `-1.0 ... 1.0` (`x`: left `-1` / right `+1`; `y`: up `-1` / down `+1`, matching Orbis `ScePadData`)
    @Published public var leftStick: CGPoint = .zero {
        didSet { pushStateToOrbisHLE() }
    }
    @Published public var rightStick: CGPoint = .zero {
        didSet { pushStateToOrbisHLE() }
    }
    @Published public var l2Trigger: Float = 0.0
    @Published public var r2Trigger: Float = 0.0
    @Published public var showTouchOverlay: Bool = true
    @Published public var overlayOpacity: Double = 0.78

    private let radialDeadzone: CGFloat = 0.08
    private let digitalTriggerThreshold: Float = 0.15

    public init() {
        observeControllers()
        pushStateToOrbisHLE()
    }

    private func pushStateToOrbisHLE() {
        let snap = currentOrbisSnapshot
        bbios_hle_set_pad_state(
            snap.buttons,
            snap.leftStickX,
            snap.leftStickY,
            snap.rightStickX,
            snap.rightStickY,
            snap.l2Analog,
            snap.r2Analog
        )
    }

    public var currentOrbisSnapshot: OrbisPadSnapshot {
        OrbisPadSnapshot(
            buttons: activeButtons.rawValue,
            leftStickX: OrbisPadSnapshot.encodeAxis(leftStick.x),
            leftStickY: OrbisPadSnapshot.encodeAxis(leftStick.y),
            rightStickX: OrbisPadSnapshot.encodeAxis(rightStick.x),
            rightStickY: OrbisPadSnapshot.encodeAxis(rightStick.y),
            l2Analog: OrbisPadSnapshot.encodeTrigger(l2Trigger),
            r2Analog: OrbisPadSnapshot.encodeTrigger(r2Trigger)
        )
    }

    private func observeControllers() {
        updateControllerState()
        NotificationCenter.default.addObserver(
            forName: .GCControllerDidConnect, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.updateControllerState() }
        }
        NotificationCenter.default.addObserver(
            forName: .GCControllerDidDisconnect, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.updateControllerState() }
        }
    }

    private func updateControllerState() {
        if let pad = GCController.controllers().first {
            connectedControllerName = pad.vendorName ?? "Controle Bluetooth (MFi/DualSense)"
            showTouchOverlay = false
            bindHardwareGamepad(pad)
        } else {
            connectedControllerName = nil
            showTouchOverlay = true
        }
    }

    private func bindHardwareGamepad(_ controller: GCController) {
        guard let gamepad = controller.extendedGamepad else { return }

        gamepad.valueChangedHandler = { [weak self] pad, _ in
            Task { @MainActor [weak self] in
                self?.readExtendedGamepadState(pad)
            }
        }
    }

    private func applyDeadzone(x: Float, yInvertedForOrbis: Float) -> CGPoint {
        let vx = CGFloat(x)
        let vy = CGFloat(yInvertedForOrbis)
        let mag = hypot(vx, vy)
        guard mag > radialDeadzone else { return .zero }
        let rescaled = min((mag - radialDeadzone) / (1.0 - radialDeadzone), 1.0)
        let scale = rescaled / mag
        return CGPoint(x: vx * scale, y: vy * scale)
    }

    private func readExtendedGamepadState(_ pad: GCExtendedGamepad) {
        // GCController thumbstick Y is +1 up / -1 down; Orbis ScePadData Y is -1 (0x00) up / +1 (0xFF) down
        leftStick = applyDeadzone(
            x: pad.leftThumbstick.xAxis.value,
            yInvertedForOrbis: -pad.leftThumbstick.yAxis.value
        )
        rightStick = applyDeadzone(
            x: pad.rightThumbstick.xAxis.value,
            yInvertedForOrbis: -pad.rightThumbstick.yAxis.value
        )

        l2Trigger = pad.leftTrigger.value
        r2Trigger = pad.rightTrigger.value

        var mask: OrbisPadButtons = []
        if pad.leftThumbstickButton?.isPressed == true  { mask.insert(.l3) }
        if pad.rightThumbstickButton?.isPressed == true { mask.insert(.r3) }
        if pad.buttonMenu.isPressed                     { mask.insert(.options) }

        if pad.dpad.up.isPressed                        { mask.insert(.dpadUp) }
        if pad.dpad.right.isPressed                     { mask.insert(.dpadRight) }
        if pad.dpad.down.isPressed                      { mask.insert(.dpadDown) }
        if pad.dpad.left.isPressed                      { mask.insert(.dpadLeft) }

        if pad.leftTrigger.value > digitalTriggerThreshold || pad.leftTrigger.isPressed {
            mask.insert(.l2)
        }
        if pad.rightTrigger.value > digitalTriggerThreshold || pad.rightTrigger.isPressed {
            mask.insert(.r2)
        }
        if pad.leftShoulder.isPressed                   { mask.insert(.l1) }
        if pad.rightShoulder.isPressed                  { mask.insert(.r1) }

        if pad.buttonY.isPressed                        { mask.insert(.triangle) }
        if pad.buttonB.isPressed                        { mask.insert(.circle) }
        if pad.buttonA.isPressed                        { mask.insert(.cross) }
        if pad.buttonX.isPressed                        { mask.insert(.square) }

        // DualSense / DualShock native touchpad click, with Share/Options secondary button fallback on MFi pads
        if let dualSense = pad as? GCDualSenseGamepad, dualSense.touchpadButton.isPressed {
            mask.insert(.touchPad)
        } else if let dualShock = pad as? GCDualShockGamepad, dualShock.touchpadButton.isPressed {
            mask.insert(.touchPad)
        } else if pad.buttonOptions?.isPressed == true {
            mask.insert(.touchPad)
        }

        activeButtons = mask
    }

    public func setButton(_ button: OrbisPadButtons, pressed: Bool) {
        if pressed {
            activeButtons.insert(button)
            if button == .l2 { l2Trigger = 1.0 }
            if button == .r2 { r2Trigger = 1.0 }
        } else {
            activeButtons.remove(button)
            if button == .l2 { l2Trigger = 0.0 }
            if button == .r2 { r2Trigger = 0.0 }
        }
    }

    /// Sends a momentary button press (used by double-tap R3 Target Lock-On and L3 Jump/Sprint click)
    public func pulseButton(_ button: OrbisPadButtons, durationNanoseconds: UInt64 = 120_000_000) {
        activeButtons.insert(button)
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: durationNanoseconds)
            self?.activeButtons.remove(button)
        }
    }
}

/// Dual Virtual Analog Thumbstick for iPhone Air 19.5:9 Touch Overlay (Movement+L3 & Camera+Double-Tap R3 Lock-On)
public struct VirtualThumbstickView: View {
    public let label: String
    public let radius: CGFloat
    public let isClickPressed: Bool
    public let onVectorChanged: (CGPoint) -> Void
    public let onDoubleTapStickClick: () -> Void

    @State private var knobOffset: CGSize = .zero
    @State private var isDragging: Bool = false
    @State private var dragBeganAt: Date = .distantPast
    @State private var lastQuickTapEndedAt: Date = .distantPast

    private let deadzoneFraction: CGFloat = 0.08

    public init(
        label: String,
        radius: CGFloat = 56,
        isClickPressed: Bool = false,
        onVectorChanged: @escaping (CGPoint) -> Void,
        onDoubleTapStickClick: @escaping () -> Void
    ) {
        self.label = label
        self.radius = radius
        self.isClickPressed = isClickPressed
        self.onVectorChanged = onVectorChanged
        self.onDoubleTapStickClick = onDoubleTapStickClick
    }

    public var body: some View {
        ZStack {
            // Outer analog gate ring
            Circle()
                .fill(Color.black.opacity(0.42))
                .frame(width: radius * 2, height: radius * 2)
                .overlay(
                    Circle()
                        .stroke(
                            isClickPressed ? Color.red.opacity(0.9) :
                                (isDragging ? Color.white.opacity(0.65) : Color.white.opacity(0.28)),
                            lineWidth: isClickPressed ? 2.2 : 1.2
                        )
                )

            // Cardinal guide ticks
            VStack {
                Capsule().fill(Color.white.opacity(0.18)).frame(width: 2, height: 7)
                Spacer()
                Capsule().fill(Color.white.opacity(0.18)).frame(width: 2, height: 7)
            }
            .frame(height: radius * 1.72)

            HStack {
                Capsule().fill(Color.white.opacity(0.18)).frame(width: 7, height: 2)
                Spacer()
                Capsule().fill(Color.white.opacity(0.18)).frame(width: 7, height: 2)
            }
            .frame(width: radius * 1.72)

            // Movable thumb cap
            Circle()
                .fill(
                    isClickPressed
                        ? Color.red.opacity(0.78)
                        : (isDragging ? Color.white.opacity(0.42) : Color.white.opacity(0.24))
                )
                .frame(width: radius * 0.86, height: radius * 0.86)
                .overlay(
                    Text(label)
                        .font(.system(size: 9, weight: .bold, design: .monospaced))
                        .foregroundColor(.white.opacity(0.92))
                        .multilineTextAlignment(.center)
                )
                .offset(knobOffset)
        }
        .frame(width: radius * 2, height: radius * 2)
        .contentShape(Circle())
        .gesture(
            DragGesture(minimumDistance: 0)
                .onChanged { value in
                    if !isDragging {
                        isDragging = true
                        dragBeganAt = Date()
                    }
                    let dx = value.translation.width
                    let dy = value.translation.height
                    let dist = hypot(dx, dy)
                    let clampedDist = min(dist, radius)
                    let angle = atan2(dy, dx)

                    knobOffset = CGSize(
                        width: cos(angle) * clampedDist,
                        height: sin(angle) * clampedDist
                    )

                    let normMag = clampedDist / radius
                    if normMag <= deadzoneFraction {
                        onVectorChanged(.zero)
                    } else {
                        let rescaled = (normMag - deadzoneFraction) / (1.0 - deadzoneFraction)
                        onVectorChanged(
                            CGPoint(
                                x: cos(angle) * rescaled,
                                y: sin(angle) * rescaled
                            )
                        )
                    }
                }
                .onEnded { value in
                    let now = Date()
                    let tapDuration = now.timeIntervalSince(dragBeganAt)
                    let travel = hypot(value.translation.width, value.translation.height)

                    // Zero-delay double-tap detector inside DragGesture (triggers R3 Lock-On or L3 Click)
                    if tapDuration < 0.24 && travel < 12 {
                        if now.timeIntervalSince(lastQuickTapEndedAt) < 0.32 {
                            onDoubleTapStickClick()
                            lastQuickTapEndedAt = .distantPast
                        } else {
                            lastQuickTapEndedAt = now
                        }
                    }

                    isDragging = false
                    knobOffset = .zero
                    onVectorChanged(.zero)
                }
        )
    }
}

public struct HunterTouchOverlayView: View {
    @ObservedObject var input: HunterInputManager
    @State private var showOpacitySlider: Bool = false

    public init(input: HunterInputManager) {
        self.input = input
    }

    public var body: some View {
        VStack(spacing: 0) {
            // Top Shoulder & Utility Row: L2 (Parry) / L1 (Trick) --- Touchpad / Options / HUD Opacity --- R1 / R2
            HStack(alignment: .top) {
                HStack(spacing: 10) {
                    padButton("L2 Parry", .l2, horizontalPad: 14, verticalPad: 11)
                    padButton("L1 Trick", .l1, horizontalPad: 14, verticalPad: 11)
                }

                Spacer()

                VStack(spacing: 6) {
                    HStack(spacing: 10) {
                        padButton("TOUCH", .touchPad, horizontalPad: 10, verticalPad: 8)
                        padButton("OPT", .options, horizontalPad: 10, verticalPad: 8)
                        Button {
                            showOpacitySlider.toggle()
                        } label: {
                            Text(String(format: "HUD %d%%", Int((input.overlayOpacity * 100).rounded())))
                                .font(.system(size: 10, weight: .bold, design: .monospaced))
                                .foregroundColor(.white.opacity(0.9))
                                .padding(.horizontal, 9)
                                .padding(.vertical, 8)
                                .background(
                                    RoundedRectangle(cornerRadius: 8)
                                        .fill(showOpacitySlider ? Color.red.opacity(0.55) : Color.black.opacity(0.45))
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 8)
                                        .stroke(Color.white.opacity(0.28), lineWidth: 1)
                                )
                        }
                    }

                    if showOpacitySlider {
                        HStack(spacing: 8) {
                            Image(systemName: "circle.lefthalf.filled")
                                .font(.caption2)
                                .foregroundColor(.white)
                            Slider(value: $input.overlayOpacity, in: 0.20...1.00, step: 0.05)
                                .frame(width: 140)
                                .tint(.red)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(Capsule().fill(Color.black.opacity(0.68)))
                    }
                }

                Spacer()

                HStack(spacing: 10) {
                    padButton("R1 Atk", .r1, horizontalPad: 14, verticalPad: 11)
                    padButton("R2 Heavy", .r2, horizontalPad: 14, verticalPad: 11)
                }
            }
            .padding(.horizontal, 22)
            .padding(.top, 10)

            Spacer()

            // Bottom Widescreen Ergonomic Row (2736x1260 19.5:9 iPhone Air):
            // [D-Pad + L3] + [Left Analog Stick]  <--->  [Right Analog Stick (2xTap R3)] + [Hunter Action Cluster]
            HStack(alignment: .bottom, spacing: 18) {
                // Left Cluster: D-Pad + Left Virtual Analog Stick
                HStack(alignment: .bottom, spacing: 16) {
                    VStack(spacing: 5) {
                        padButton("▲ +5", .dpadUp, horizontalPad: 10, verticalPad: 8)
                        HStack(spacing: 14) {
                            padButton("◀", .dpadLeft, horizontalPad: 11, verticalPad: 8)
                            padButton("▶", .dpadRight, horizontalPad: 11, verticalPad: 8)
                        }
                        padButton("▼", .dpadDown, horizontalPad: 11, verticalPad: 8)
                        padButton("L3 Run", .l3, horizontalPad: 10, verticalPad: 6)
                            .padding(.top, 3)
                    }

                    VirtualThumbstickView(
                        label: "MOVE\n2×L3",
                        radius: 56,
                        isClickPressed: input.activeButtons.contains(.l3),
                        onVectorChanged: { vec in
                            input.leftStick = vec
                        },
                        onDoubleTapStickClick: {
                            input.pulseButton(.l3)
                        }
                    )
                }

                Spacer()

                // Right Cluster: Right Virtual Analog Stick (Double-Tap R3 Lock-On) + Hunter Action Buttons
                HStack(alignment: .bottom, spacing: 16) {
                    VirtualThumbstickView(
                        label: "CAM\n2×R3",
                        radius: 56,
                        isClickPressed: input.activeButtons.contains(.r3),
                        onVectorChanged: { vec in
                            input.rightStick = vec
                        },
                        onDoubleTapStickClick: {
                            input.pulseButton(.r3)
                        }
                    )

                    VStack(spacing: 6) {
                        padButton("△ Vial", .triangle, horizontalPad: 13, verticalPad: 9)
                        HStack(spacing: 14) {
                            padButton("□ Item", .square, horizontalPad: 12, verticalPad: 9)
                            padButton("○ Dodge", .circle, horizontalPad: 12, verticalPad: 9)
                        }
                        HStack(spacing: 10) {
                            padButton("✕ Act", .cross, horizontalPad: 12, verticalPad: 9)
                            padButton("R3 Lock", .r3, horizontalPad: 11, verticalPad: 9)
                        }
                    }
                }
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 16)
        }
        .opacity(input.overlayOpacity)
    }

    private func padButton(
        _ label: String,
        _ mask: OrbisPadButtons,
        horizontalPad: CGFloat = 12,
        verticalPad: CGFloat = 10
    ) -> some View {
        Text(label)
            .font(.system(size: 11, weight: .bold, design: .monospaced))
            .foregroundColor(.white.opacity(0.95))
            .padding(.horizontal, horizontalPad)
            .padding(.vertical, verticalPad)
            .background(
                RoundedRectangle(cornerRadius: 10)
                    .fill(input.activeButtons.contains(mask) ? Color.red.opacity(0.68) : Color.black.opacity(0.45))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .stroke(Color.white.opacity(0.32), lineWidth: 1)
            )
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { _ in input.setButton(mask, pressed: true) }
                    .onEnded { _ in input.setButton(mask, pressed: false) }
            )
    }
}
