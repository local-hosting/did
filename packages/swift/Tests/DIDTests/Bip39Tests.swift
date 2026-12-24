import DID
import Foundation
import Testing

@Suite("English BIP39")
struct Bip39Tests {
  private let abandon12 =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

  @Test("round-trips entropy through a 12-word phrase")
  func entropyRoundTrip() throws {
    let entropy = try englishMnemonicToEntropy(abandon12)
    #expect(entropy.count == 16)
    #expect(try entropyToEnglishMnemonic(entropy) == abandon12)
    #expect(validateEnglishMnemonic(abandon12))
  }

  @Test("derives a stable 64-byte seed")
  func stableSeed() throws {
    let a = try mnemonicToSeed(abandon12)
    let b = try mnemonicToSeed(abandon12)
    #expect(a.count == 64)
    #expect(a == b)
  }

  @Test("generates a checksum-valid 24-word phrase")
  func generate24() throws {
    let phrase = try generateEnglishMnemonic(strengthBits: 256)
    #expect(phrase.split(separator: " ").count == 24)
    #expect(validateEnglishMnemonic(phrase))
  }
}
