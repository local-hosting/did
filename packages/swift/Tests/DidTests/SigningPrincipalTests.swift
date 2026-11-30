import Foundation
import Testing
@testable import DID

@Suite("signing principal")
struct SigningPrincipalTests {
  init() {
    configureEntitySigningRegistry(
      createEntitySigningRegistry(
        CreateEntitySigningRegistryOptions(methods: ["user", "worker", "agent"])
      )
    )
  }

  @Test("distinct DIDs per entity kind from same seed")
  func distinctDidsPerEntityKindFromSameSeed() throws {
    let seed = Data(repeating: 9, count: 64)
    let user = try createSigningPrincipalFromSeed(seed, kind: "user")
    let worker = try createSigningPrincipalFromSeed(seed, kind: "worker")
    let agent = try createSigningPrincipalFromSeed(seed, kind: "agent")
    #expect(user.did.hasPrefix("did:user:z"))
    #expect(worker.did.hasPrefix("did:worker:z"))
    #expect(agent.did.hasPrefix("did:agent:z"))
    #expect(user.did != worker.did)
    #expect(Set([user.did, worker.did, agent.did]).count == 3)
  }

  @Test("entitySigningDid matches principal")
  func entitySigningDidMatchesPrincipal() throws {
    let seed = Data(repeating: 3, count: 64)
    let user = try createSigningPrincipalFromSeed(seed, kind: "user")
    #expect(try entitySigningDidFromPublicKey(user.publicKey, kind: "user") == user.did)
  }

  @Test("unregistered kind fails")
  func unregisteredKindFails() {
    let seed = Data(repeating: 1, count: 64)
    #expect(throws: SigningPrincipalError.self) {
      try createSigningPrincipalFromSeed(seed, kind: "locker")
    }
  }
}