import AVFoundation
import SwiftUI

struct QRScannerSheet: View {
    let onScan: (URL) -> Void
    let onCancel: () -> Void

    @State private var manualURL = ""
    @State private var cameraUnavailableMessage: String?

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                if let message = cameraUnavailableMessage {
                    ContentUnavailableView(
                        "Camera Unavailable",
                        systemImage: "qrcode.viewfinder",
                        description: Text(message)
                    )
                    .frame(maxHeight: 280)
                } else {
                    ZStack(alignment: .bottom) {
                        CameraQRPreview(
                            onScan: onScan,
                            onCameraUnavailable: { cameraUnavailableMessage = $0 }
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 16))
                        .padding(.horizontal)

                        Text("On your MacBook, open firefox.com/pair and point the camera at the QR code.")
                            .font(.footnote)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 8)
                            .background(.ultraThinMaterial, in: Capsule())
                            .padding(.bottom, 16)
                    }
                }

                VStack(alignment: .leading, spacing: 8) {
                    Text("Or paste a pairing URL")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    HStack {
                        TextField("https://accounts.firefox.com/pair#...", text: $manualURL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .textFieldStyle(.roundedBorder)
                        Button("Pair") {
                            if let url = URL(string: manualURL.trimmingCharacters(in: .whitespacesAndNewlines)) {
                                onScan(url)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(URL(string: manualURL.trimmingCharacters(in: .whitespacesAndNewlines)) == nil)
                    }
                }
                .padding(.horizontal)
                .padding(.bottom)
            }
            .navigationTitle("Scan Pairing QR")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
            }
        }
    }
}

private struct CameraQRPreview: UIViewControllerRepresentable {
    let onScan: (URL) -> Void
    let onCameraUnavailable: (String) -> Void

    func makeUIViewController(context: Context) -> QRScannerViewController {
        let controller = QRScannerViewController()
        controller.onScan = onScan
        controller.onCameraUnavailable = onCameraUnavailable
        return controller
    }

    func updateUIViewController(_ uiViewController: QRScannerViewController, context: Context) {}
}

private final class QRScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onScan: ((URL) -> Void)?
    var onCameraUnavailable: ((String) -> Void)?

    private let captureSession = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var didEmitCode = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        configureCamera()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        if captureSession.isRunning {
            captureSession.stopRunning()
        }
    }

    private func configureCamera() {
        guard let device = AVCaptureDevice.default(for: .video) else {
            onCameraUnavailable?("No camera found on this device. Paste a pairing URL below instead.")
            return
        }

        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            startSession(device: device)
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async {
                    if granted {
                        self?.startSession(device: device)
                    } else {
                        self?.onCameraUnavailable?("Camera access was denied. Enable it in Settings or sign in with email.")
                    }
                }
            }
        default:
            onCameraUnavailable?("Camera access is disabled. Enable it in Settings or sign in with email.")
        }
    }

    private func startSession(device: AVCaptureDevice) {
        do {
            let input = try AVCaptureDeviceInput(device: device)
            guard captureSession.canAddInput(input) else {
                onCameraUnavailable?("Unable to initialize camera input.")
                return
            }
            captureSession.addInput(input)

            let output = AVCaptureMetadataOutput()
            guard captureSession.canAddOutput(output) else {
                onCameraUnavailable?("Unable to configure QR scanner output.")
                return
            }
            captureSession.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]

            let layer = AVCaptureVideoPreviewLayer(session: captureSession)
            layer.videoGravity = .resizeAspectFill
            layer.frame = view.bounds
            view.layer.addSublayer(layer)
            previewLayer = layer

            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.captureSession.startRunning()
            }
        } catch {
            onCameraUnavailable?("Camera setup failed: \(error.localizedDescription)")
        }
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !didEmitCode,
              let object = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              let string = object.stringValue,
              let url = URL(string: string) else {
            return
        }
        didEmitCode = true
        captureSession.stopRunning()
        onScan?(url)
    }
}
