#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

public typealias AliasWordTriplet = ([String], [String], [String])

public struct GenerateAliasFromTripletOptions {
  public var dedupSlots: Bool
  public var lowercase: Bool

  public init(dedupSlots: Bool = false, lowercase: Bool = true) {
    self.dedupSlots = dedupSlots
    self.lowercase = lowercase
  }
}

public func generateAliasFromTriplet(
  _ plainInput: String,
  wordlists: AliasWordTriplet,
  options: GenerateAliasFromTripletOptions = .init()
) throws -> String {
  guard !plainInput.isEmpty else { throw DidDisplayError.invalidInput }
  let digest = Insecure.MD5.hash(data: Data(plainInput.utf8))
  let bytes = Array(digest)
  let indices = try compressDisplayBytes(bytes, target: 3)
  guard indices.count == 3 else { throw DidDisplayError.compressFailed }

  let (list0, list1, list2) = wordlists
  var used = Set<String>()
  func pick(_ list: [String], _ i: Int, _ label: Int) throws -> String {
    guard !list.isEmpty else { throw DidDisplayError.emptyWordList(label) }
    if !options.dedupSlots {
      return list[i % list.count]
    }
    for offset in 0 ..< list.count {
      let w = list[(i + offset) % list.count]
      if !used.contains(w) { return w }
    }
    return list[i % list.count]
  }

  let w0 = try pick(list0, indices[0], 0)
  used.insert(w0)
  let w1 = try pick(list1, indices[1], 1)
  used.insert(w1)
  let w2 = try pick(list2, indices[2], 2)
  let words = [w0, w1, w2]
  if options.lowercase {
    return words.map { $0.lowercased() }.joined(separator: "-")
  }
  return words.joined(separator: "-")
}

public func aliasToName(_ alias: String) -> String {
  alias
    .split(separator: "-")
    .map { part in
      guard let first = part.first else { return String(part) }
      return String(first).uppercased() + part.dropFirst().lowercased()
    }
    .joined(separator: " ")
}