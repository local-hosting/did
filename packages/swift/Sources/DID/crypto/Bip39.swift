import Bip39
import Foundation

public enum Bip39Error: Error, LocalizedError {
  case invalidStrength(Int)
  case invalidEntropy
  case invalidMnemonic

  public var errorDescription: String? {
    switch self {
    case .invalidStrength(let bits):
      return "BIP39 strength must be 128, 160, 192, 224, or 256 bits (got \(bits))"
    case .invalidEntropy:
      return "BIP39 entropy must be 16, 20, 24, 28, or 32 bytes"
    case .invalidMnemonic:
      return "Invalid English BIP39 mnemonic"
    }
  }
}

private let validStrengthBits: Set<Int> = [128, 160, 192, 224, 256]

/// Generate a new English BIP39 phrase. `strengthBits` is 128–256 in steps of 32.
public func generateEnglishMnemonic(strengthBits: Int = 128) throws -> String {
  guard validStrengthBits.contains(strengthBits) else {
    throw Bip39Error.invalidStrength(strengthBits)
  }
  let entropy = generateSecureRandom(strengthBits / 8)
  return try entropyToEnglishMnemonic(entropy)
}

/// True when `phrase` is a checksum-valid English BIP39 mnemonic.
public func validateEnglishMnemonic(_ phrase: String) -> Bool {
  let words = phrase.split(separator: " ").map(String.init)
  return Bip39.Mnemonic.isValid(phrase: words)
}

/// Encode entropy bytes as an English BIP39 phrase.
public func entropyToEnglishMnemonic(_ entropy: Data) throws -> String {
  do {
    let parsed = try Bip39.Mnemonic(entropy: Array(entropy))
    return parsed.mnemonic().joined(separator: " ")
  } catch {
    throw Bip39Error.invalidEntropy
  }
}

/// Decode a checksum-valid English BIP39 phrase to entropy bytes.
public func englishMnemonicToEntropy(_ phrase: String) throws -> Data {
  let words = phrase.split(separator: " ").map(String.init)
  do {
    let parsed = try Bip39.Mnemonic(mnemonic: words)
    return Data(parsed.entropy)
  } catch {
    throw Bip39Error.invalidMnemonic
  }
}

/// BIP39 seed (64 bytes) from an English mnemonic and optional passphrase.
public func mnemonicToSeed(_ mnemonic: String, passphrase: String = "") throws -> Data {
  let words = mnemonic.split(separator: " ").map(String.init)
  do {
    let parsed = try Bip39.Mnemonic(mnemonic: words)
    return Data(parsed.seed(password: passphrase))
  } catch {
    throw Bip39Error.invalidMnemonic
  }
}

/// English BIP39 wordlist (2048 words).
public func englishBip39Wordlist() -> [String] {
  Bip39.Wordlist.english.words
}

/// True when `word` is in the English BIP39 wordlist.
public func isEnglishBip39Word(_ word: String) -> Bool {
  Bip39.Wordlist.english.indexes[word] != nil
}
