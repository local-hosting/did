import Bip39
import Foundation

public func mnemonicToSeed(_ mnemonic: String) throws -> Data {
  let words = mnemonic.split(separator: " ").map(String.init)
  let parsed = try Bip39.Mnemonic(mnemonic: words)
  return Data(parsed.seed())
}