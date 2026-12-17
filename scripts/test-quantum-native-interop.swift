import Foundation

private struct Request: Decodable {
  let seed: String
  let identity: QuantumPublicIdentity
  let signature: QuantumSignature
  let envelope: QuantumCiphertext
}

private struct Response: Encodable {
  let identity: QuantumPublicIdentity
  let signature: QuantumSignature
  let envelope: QuantumCiphertext
}

private enum InteropError: Error {
  case unsupportedPlatform
  case invalidInput
  case mismatch
}

@main
struct QuantumInterop {
  @available(macOS 26.0, iOS 26.0, *)
  static func run() throws {
    let request = try JSONDecoder().decode(Request.self, from: FileHandle.standardInput.readDataToEndOfFile())
    guard let seed = Data(base64Encoded: request.seed) else { throw InteropError.invalidInput }
    let identity = try QuantumIdentity(seed: seed)
    let message = Data("cross-platform hybrid operation".utf8)
    guard identity.publicIdentity.did == request.identity.did,
          try verifyQuantumIdentity(request.identity, expectedDid: identity.publicIdentity.did),
          try verifyQuantumSignature(
            request.identity, expectedDid: identity.publicIdentity.did, message: message, signature: request.signature
          ),
          try identity.decrypt(request.envelope) == message else {
      throw InteropError.mismatch
    }
    let output = Response(
      identity: identity.publicIdentity,
      signature: try identity.sign(message),
      envelope: try encryptQuantum(request.identity, expectedDid: identity.publicIdentity.did, plaintext: message)
    )
    FileHandle.standardOutput.write(try JSONEncoder().encode(output))
  }

  static func main() throws {
    if #available(macOS 26.0, iOS 26.0, *) {
      try run()
    } else {
      throw InteropError.unsupportedPlatform
    }
  }
}
