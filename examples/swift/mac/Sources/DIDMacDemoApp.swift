import AppKit
import DIDExampleHelpers
import SwiftUI

@main
struct DIDMacDemoApp: App {
  @StateObject private var model = DIDMacDemoModel()

  var body: some Scene {
    WindowGroup {
      Form {
        Section("Entity signing — DID demo") {
          Text("@local-hosting/did · secp256k1 · ES256K JWT")
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        Section("Signing principal") {
          Text(model.didText)
            .font(.caption.monospaced())
            .textSelection(.enabled)
        }
        Section("JWT") {
          Text(model.jwtText)
            .font(.caption.monospaced())
            .lineLimit(8)
            .textSelection(.enabled)
        }
        Section("Status") {
          Text(model.status)
        }
        Section {
          Button("Run demo") {
            Task { await model.runDemo() }
          }
          .disabled(model.isRunning)
        }
      }
      .formStyle(.grouped)
      .frame(minWidth: 480, minHeight: 360)
      .padding()
      .onAppear {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
      }
    }
  }
}

@MainActor
final class DIDMacDemoModel: ObservableObject {
  @Published var didText = "—"
  @Published var jwtText = "Tap Run demo to mint and verify a JWT."
  @Published var status = "Ready"
  @Published var isRunning = false

  func runDemo() async {
    isRunning = true
    status = "Running…"
    do {
      let result = try await IdentityDemo.run(audience: "did-examples-browser")
      didText = result.did
      jwtText = result.jwt
      status = "Verify: ok (ES256K)"
    } catch {
      status = error.localizedDescription
    }
    isRunning = false
  }
}