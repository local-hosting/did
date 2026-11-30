import AppKit
import DIDExampleHelpers
import SwiftUI

@main
struct DIDMacDemoApp: App {
  @StateObject private var model = DIDMacDemoModel()

  var body: some Scene {
    WindowGroup {
      ScrollView {
        Form {
          Section("Consumer demo") {
            Text("@local-hosting/did · BIP39 · display · shared-key · ES256K JWT")
              .font(.caption)
              .foregroundStyle(.secondary)
          }
          Section("BIP39 → DID") {
            Text(model.bip39Text)
              .font(.caption.monospaced())
              .textSelection(.enabled)
          }
          Section("Display") {
            LabeledContent("alias", value: model.alias)
            LabeledContent("name", value: model.name)
            LabeledContent("color", value: model.color)
          }
          Section("JWT") {
            Text(model.jwtText)
              .font(.caption.monospaced())
              .lineLimit(6)
              .textSelection(.enabled)
          }
          Section("Shared key") {
            Text(model.sharedKeyText)
              .font(.caption.monospaced())
              .lineLimit(12)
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
      }
      .frame(minWidth: 520, minHeight: 520)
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
  @Published var bip39Text = "—"
  @Published var alias = "—"
  @Published var name = "—"
  @Published var color = "—"
  @Published var jwtText = "Tap Run demo."
  @Published var sharedKeyText = "—"
  @Published var status = "Ready"
  @Published var isRunning = false

  func runDemo() async {
    isRunning = true
    status = "Running…"
    do {
      let result = try await ConsumerDemo.run(
        audience: DemoConstants.audienceBrowser,
        goldenUserDid: DemoConstants.goldenUserDid
      )
      try ConsumerDemo.validate(result)
      bip39Text = ConsumerDemo.formatBip39Consistency(result, goldenDid: DemoConstants.goldenUserDid)
      alias = result.alias
      name = result.name
      color = result.color
      jwtText = result.jwt
      sharedKeyText = ConsumerDemo.formatSharedKeyRoundTrip(result)
      status = "ok — BIP39, JWT, shared-key"
    } catch {
      status = error.localizedDescription
    }
    isRunning = false
  }
}