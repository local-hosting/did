import XCTest
@testable import Did

final class SigningPrincipalTests: XCTestCase {
  override func setUp() {
    super.setUp()
    configureEntitySigningRegistry(
      createEntitySigningRegistry(
        CreateEntitySigningRegistryOptions(methods: ["user", "worker", "agent"])
      )
    )
  }

  func testDistinctDidsPerEntityKindFromSameSeed() throws {
    let seed = Data(repeating: 9, count: 64)
    let user = try createSigningPrincipalFromSeed(seed, kind: "user")
    let worker = try createSigningPrincipalFromSeed(seed, kind: "worker")
    let agent = try createSigningPrincipalFromSeed(seed, kind: "agent")
    XCTAssertTrue(user.did.hasPrefix("did:user:z"))
    XCTAssertTrue(worker.did.hasPrefix("did:worker:z"))
    XCTAssertTrue(agent.did.hasPrefix("did:agent:z"))
    XCTAssertNotEqual(user.did, worker.did)
    XCTAssertEqual(Set([user.did, worker.did, agent.did]).count, 3)
  }

  func testEntitySigningDidMatchesPrincipal() throws {
    let seed = Data(repeating: 3, count: 64)
    let user = try createSigningPrincipalFromSeed(seed, kind: "user")
    XCTAssertEqual(try entitySigningDidFromPublicKey(user.publicKey, kind: "user"), user.did)
  }

  func testUnregisteredKindFails() {
    let seed = Data(repeating: 1, count: 64)
    XCTAssertThrowsError(try createSigningPrincipalFromSeed(seed, kind: "locker")) { error in
      guard case SigningPrincipalError.unregisteredEntityKind = error else {
        return XCTFail("expected unregisteredEntityKind, got \(error)")
      }
    }
  }
}
