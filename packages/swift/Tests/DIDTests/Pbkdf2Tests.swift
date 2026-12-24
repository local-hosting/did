import DID
import Foundation
import Testing

@Suite("pbkdf2Sha256")
struct Pbkdf2Tests {
  @Test("matches the PBKDF2-HMAC-SHA256 password/salt vector")
  func rfcVector() throws {
    let derived = try pbkdf2Sha256(
      password: Data("password".utf8),
      salt: Data("salt".utf8),
      iterations: 1,
      length: 32
    )
    #expect(derived.map { String(format: "%02x", $0) }.joined() ==
      "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
  }

  @Test("rejects a non-positive iteration count")
  func rejectsZeroIterations() {
    #expect(throws: Pbkdf2Error.self) {
      try pbkdf2Sha256(
        password: Data("password".utf8),
        salt: Data("salt".utf8),
        iterations: 0,
        length: 32
      )
    }
  }
}
