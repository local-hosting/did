import DID
import Foundation
import Testing

@Suite("signing principal")
struct SigningPrincipalTests {
  @Test("explicit entity kind yields distinct DIDs from same seed material")
  func explicitEntityKindYieldsDistinctDidsFromSameSeed() throws {
    try WireTestScope.withEntitySigningRegistry(
      CreateEntitySigningRegistryOptions(methods: ["user", "worker", "agent"])
    ) {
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
  }

  @Test("rejects DIDs whose key body exceeds the multibase cap")
  func rejectsOversizedMultibaseBody() throws {
    try WireTestScope.withEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["user"])) {
      let atCap = "did:user:z" + String(repeating: "2", count: maxSigningMultibaseBodyLen)
      #expect(parseEntitySigningDid(atCap) != nil)
      #expect(parseEntitySigningDid(atCap + "2") == nil)
    }
  }

  @Test("entitySigningDid matches principal")
  func entitySigningDidMatchesPrincipal() throws {
    try WireTestScope.withEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["user"])) {
      let seed = Data(repeating: 3, count: 64)
      let user = try createSigningPrincipalFromSeed(seed, kind: "user")
      #expect(try entitySigningDidFromPublicKey(user.publicKey, kind: "user") == user.did)
    }
  }

  @Test("unregistered kind fails")
  func unregisteredKindFails() throws {
    try WireTestScope.withEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["user"])) {
      let seed = Data(repeating: 1, count: 64)
      #expect(throws: SigningPrincipalError.self) {
        try createSigningPrincipalFromSeed(seed, kind: "locker")
      }
    }
  }
}