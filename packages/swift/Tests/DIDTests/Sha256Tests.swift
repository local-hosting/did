import DID
import Foundation
import Testing

@Suite("sha256")
struct Sha256Tests {
  @Test("matches the empty-string digest")
  func emptyDigest() {
    #expect(sha256Hex(Data()) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    #expect(sha256Bytes(Data()).count == 32)
  }

  @Test("matches the abc digest")
  func abcDigest() {
    #expect(sha256Hex(Data("abc".utf8)) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
  }
}
