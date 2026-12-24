import DID
import Foundation
#if canImport(Security)
import Security
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

/// Mirrors `examples/js/lib/consumer-demo.ts`.
public enum ConsumerDemo {
  public struct Result: Sendable {
    public let mnemonic: String
    public let mnemonicWords: Int
    public let didFromMnemonicA: String
    public let didFromMnemonicB: String
    public let bip39DidConsistent: Bool
    public let bip39GoldenDidMatch: Bool?
    public let did: String
    public let jwt: String
    public let jwtValid: Bool
    public let alias: String
    public let name: String
    public let color: String
    public let sharedKeyPlaintext: String
    public let sharedKeyCiphertextJSON: String
    public let sharedKeyDecrypted: String
    public let sharedKeyRoundTripOk: Bool
  }

  public enum DemoError: Error, Sendable {
    case randomBytesFailed
    case invalidMnemonic
    case verifyFailed(String)
    case bip39ConsistencyFailed
    case goldenDidMismatch
    case sharedKeyRoundTripFailed
  }

  public static func normalizeMnemonic(_ raw: String) -> String {
    raw
      .trimmingCharacters(in: .whitespacesAndNewlines)
      .lowercased()
      .split(whereSeparator: \.isWhitespace)
      .map(String.init)
      .joined(separator: " ")
  }

  public static func mnemonicWordCount(_ mnemonic: String) -> Int {
    let normalized = normalizeMnemonic(mnemonic)
    guard !normalized.isEmpty else { return 0 }
    return normalized.split(separator: " ").count
  }

  public static func randomSeed32() throws -> Data {
    var seed = Data(count: 32)
    let filled = seed.withUnsafeMutableBytes { raw -> Bool in
      guard let base = raw.baseAddress else { return false }
      #if canImport(Security)
      return SecRandomCopyBytes(kSecRandomDefault, 32, base) == errSecSuccess
      #else
      let fd = open("/dev/urandom", O_RDONLY)
      guard fd >= 0 else { return false }
      defer { _ = close(fd) }
      var offset = 0
      while offset < 32 {
        let n = read(fd, base.advanced(by: offset), 32 - offset)
        if n <= 0 { return false }
        offset += n
      }
      return true
      #endif
    }
    guard filled else { throw DemoError.randomBytesFailed }
    return seed
  }

  private static func proveConsistentDidFromMnemonic(_ mnemonic: String, kind: String = "user") throws
    -> (principal: SigningPrincipal, didA: String, didB: String, consistent: Bool)
  {
    let normalized = normalizeMnemonic(mnemonic)
    guard !normalized.isEmpty else { throw DemoError.invalidMnemonic }
    let seed = try mnemonicToSeed(normalized)
    let first = try createSigningPrincipalFromSeed(seed, kind: kind)
    let second = try createSigningPrincipalFromSeed(seed, kind: kind)
    return (first, first.did, second.did, first.did == second.did)
  }

  public static func run(
    audience: String = DemoConstants.audienceCLI,
    mnemonic: String = DemoConstants.mnemonic24,
    goldenUserDid: String? = DemoConstants.goldenUserDid
  ) async throws -> Result {
    configureExampleDisplayRegistry()

    let normalized = normalizeMnemonic(mnemonic)
    let proof = try proveConsistentDidFromMnemonic(normalized)
    let principal = proof.principal

    let golden: String?
    if let goldenUserDid {
      golden = goldenUserDid
    } else if normalized == normalizeMnemonic(DemoConstants.mnemonic24) {
      golden = DemoConstants.goldenUserDid
    } else {
      golden = nil
    }
    let bip39GoldenDidMatch = golden.map { principal.did == $0 }

    let jwt = try await JWTUtils.createJWT(
      did: principal.did,
      privateKey: principal.privateKey,
      audience: audience,
      additionalClaims: ["surface": audience]
    )
    let verify = await JWTUtils.verifyJWT(jwt, publicKey: principal.publicKey)

    let alias = try aliasFromDid(principal.did)
    let displayName = try nameFromDid(principal.did)
    let displayColor = try colorFromDid(principal.did)

    let dek = try randomSeed32()
    let boxed = try encryptWithSharedKey(key: dek, plaintext: DemoConstants.sharedKeyPlaintext)
    let decrypted = try decryptWithSharedKey(key: dek, ciphertext: boxed)
    let roundTripOk = decrypted == DemoConstants.sharedKeyPlaintext

    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    let ciphertextJSON = String(data: try encoder.encode(boxed), encoding: .utf8) ?? "{}"

    return Result(
      mnemonic: normalized,
      mnemonicWords: mnemonicWordCount(normalized),
      didFromMnemonicA: proof.didA,
      didFromMnemonicB: proof.didB,
      bip39DidConsistent: proof.consistent,
      bip39GoldenDidMatch: bip39GoldenDidMatch,
      did: principal.did,
      jwt: jwt,
      jwtValid: verify.valid,
      alias: alias,
      name: displayName,
      color: displayColor,
      sharedKeyPlaintext: DemoConstants.sharedKeyPlaintext,
      sharedKeyCiphertextJSON: ciphertextJSON,
      sharedKeyDecrypted: decrypted,
      sharedKeyRoundTripOk: roundTripOk
    )
  }

  public static func validate(_ result: Result) throws {
    if !result.bip39DidConsistent { throw DemoError.bip39ConsistencyFailed }
    if result.bip39GoldenDidMatch == false { throw DemoError.goldenDidMismatch }
    if !result.jwtValid { throw DemoError.verifyFailed("JWT verification failed") }
    if !result.sharedKeyRoundTripOk { throw DemoError.sharedKeyRoundTripFailed }
  }

  public static func formatBip39Consistency(_ result: Result, goldenDid: String?) -> String {
    var lines = [
      "mnemonic: \(result.mnemonicWords) BIP39 words loaded",
      "did (derive 1): \(result.didFromMnemonicA)",
      "did (derive 2): \(result.didFromMnemonicB)",
      "consistent: \(result.bip39DidConsistent ? "ok" : "mismatch")"
    ]
    if let goldenDid, let goldenOk = result.bip39GoldenDidMatch {
      lines.append("golden vector: \(goldenOk ? "ok" : "mismatch")")
      lines.append("expected: \(goldenDid)")
    }
    return lines.joined(separator: "\n")
  }

  public static func formatSharedKeyRoundTrip(_ result: Result) -> String {
    [
      "plaintext: \(result.sharedKeyPlaintext)",
      "encrypted (SharedKeyCiphertext):",
      result.sharedKeyCiphertextJSON,
      "decrypted: \(result.sharedKeyDecrypted)",
      "round-trip: \(result.sharedKeyRoundTripOk ? "ok" : "mismatch")"
    ].joined(separator: "\n")
  }

  public static func printCLI(_ result: Result) {
    print("--- @local-hosting/did consumer demo (Swift) ---")
    print("")
    print(formatBip39Consistency(result, goldenDid: DemoConstants.goldenUserDid))
    print("")
    print("alias:", result.alias)
    print("name:", result.name)
    print("color:", result.color)
    print("jwt:", String(result.jwt.prefix(48)) + "…")
    print("verify:", result.jwtValid ? "ok" : "failed")
    print("")
    print(formatSharedKeyRoundTrip(result))
  }
}