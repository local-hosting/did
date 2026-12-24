import DID
import Foundation
import Testing

@Suite("hkdfSha256")
struct HkdfTests {
  private let ikm = Data("input-key-material".utf8)
  private let salt = Data("app-owned-salt".utf8)
  private let info = Data("app-owned-info".utf8)

  @Test("derives a stable 32-byte key for the same inputs")
  func stableOutput() throws {
    let a = try hkdfSha256(ikm: ikm, salt: salt, info: info, length: 32)
    let b = try hkdfSha256(ikm: ikm, salt: salt, info: info, length: 32)
    #expect(a.count == 32)
    #expect(a == b)
  }

  @Test("changes output when info changes")
  func infoChangesOutput() throws {
    let a = try hkdfSha256(ikm: ikm, salt: salt, info: info, length: 32)
    let b = try hkdfSha256(ikm: ikm, salt: salt, info: Data("other-info".utf8), length: 32)
    #expect(a != b)
  }

  @Test("rejects a non-positive length")
  func rejectsZeroLength() {
    #expect(throws: HkdfError.self) {
      try hkdfSha256(ikm: ikm, salt: salt, info: info, length: 0)
    }
  }
}
