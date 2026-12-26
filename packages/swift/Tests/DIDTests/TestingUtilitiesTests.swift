@_spi(Testing) import DID
import Foundation
import Testing

@Suite("testing utilities")
struct TestingUtilitiesTests {
  @Test("sha256Entropy is stable for the same label")
  func sha256EntropyIsStable() {
    let a = sha256Entropy("lh-did:test:slot:0")
    #expect(a == sha256Entropy("lh-did:test:slot:0"))
    #expect(a.count == 32)
  }

  @Test("pregeneratePool keeps slot order")
  func pregeneratePoolKeepsOrder() async throws {
    #expect(try await pregeneratePool(0) { $0 }.isEmpty)
    #expect(try await pregeneratePool(5) { $0 * 2 } == [0, 2, 4, 6, 8])
  }

  @Test("prewarmSigningPrincipalPool mints registered entity kind")
  func prewarmMintsRegisteredKind() async throws {
    try await withEntitySigningRegistry(createEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["user"]))) {
      let config = SigningPrincipalPoolConfig(size: 2, kind: "user") { sha256Entropy("lh-did:test-pool:user:\($0)") }
      let rows = try await prewarmSigningPrincipalPool(config)
      #expect(rows.count == 2)
      #expect(rows[0].did.hasPrefix("did:user:z"))
      #expect(rows[1].did != rows[0].did)

      let pool = try await SigningPrincipalPool.create(config)
      let first = try pool.acquire()
      _ = try pool.acquire()
      #expect(pool.remaining() == 0)
      #expect(throws: DIDError.self) { try pool.acquire() }
      pool.release(first)
      #expect(pool.remaining() == 1)
    }
  }
}
