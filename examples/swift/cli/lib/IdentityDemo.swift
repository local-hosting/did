import DID
import Foundation
import Security

public enum IdentityDemo {
  public struct Result: Sendable {
    public let did: String
    public let jwt: String
    public let verified: Bool
    public let verifyError: String?
  }

  public enum DemoError: Error, Sendable {
    case randomBytesFailed
    case verifyFailed(String)
  }

  public static func randomSeed32() throws -> Data {
    var seed = Data(count: 32)
    let status = seed.withUnsafeMutableBytes { raw in
      guard let base = raw.baseAddress else { return errSecParam }
      return SecRandomCopyBytes(kSecRandomDefault, 32, base)
    }
    guard status == errSecSuccess else { throw DemoError.randomBytesFailed }
    return seed
  }

  public static func run(audience: String = "did-examples") async throws -> Result {
    let seed = try randomSeed32()
    let principal = try createSigningPrincipalFromSeed(seed, kind: "user")
    let jwt = try await JWTUtils.createJWT(
      did: principal.did,
      privateKey: principal.privateKey,
      audience: audience,
      additionalClaims: ["demo": true]
    )
    let verify = await JWTUtils.verifyJWT(jwt, publicKey: principal.publicKey)
    if !verify.valid {
      throw DemoError.verifyFailed(verify.error ?? "JWT verification failed")
    }
    return Result(did: principal.did, jwt: jwt, verified: true, verifyError: nil)
  }

  public static func printCLI(_ result: Result) {
    print("--- @local-hosting/did identity example (Swift) ---")
    print("did:", result.did)
    let head = String(result.jwt.prefix(48))
    print("jwt:", head + "…")
    print("verify:", result.verified ? "ok" : (result.verifyError ?? "failed"))
  }
}