import Foundation

extension Data {
  public init?(hexString: String) {
    var hex = hexString
    if hex.hasPrefix("0x") { hex.removeFirst(2) }
    guard hex.count.isMultiple(of: 2) else { return nil }
    var data = Data(capacity: hex.count / 2)
    var index = hex.startIndex
    while index < hex.endIndex {
      let next = hex.index(index, offsetBy: 2)
      guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
      data.append(byte)
      index = next
    }
    self = data
  }

  public var hexString: String {
    map { String(format: "%02x", $0) }.joined()
  }

  func base58EncodedString() -> String {
    guard !isEmpty else { return "" }
    let alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
    var bytes = [UInt8](self)
    var leadingZeros = 0
    while leadingZeros < bytes.count, bytes[leadingZeros] == 0 { leadingZeros += 1 }
    var encoded = ""
    var start = leadingZeros
    while start < bytes.count {
      var carry = 0
      for index in start..<bytes.count {
        carry = carry * 256 + Int(bytes[index])
        bytes[index] = UInt8(carry / 58)
        carry %= 58
      }
      encoded = String(alphabet[carry]) + encoded
      if bytes[start] == 0 { start += 1 }
    }
    return String(repeating: "1", count: leadingZeros) + encoded
  }

  init?(base58Encoded: String) {
    guard !base58Encoded.isEmpty else { return nil }
    let alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    var leadingOnes = 0
    for char in base58Encoded {
      if char == "1" { leadingOnes += 1 } else { break }
    }
    var result: [UInt8] = []
    for char in base58Encoded {
      guard let idx = alphabet.firstIndex(of: char) else { return nil }
      let value = alphabet.distance(from: alphabet.startIndex, to: idx)
      var carry = value
      for i in 0..<result.count {
        carry += Int(result[i]) * 58
        result[i] = UInt8(carry & 0xff)
        carry >>= 8
      }
      while carry > 0 {
        result.append(UInt8(carry & 0xff))
        carry >>= 8
      }
    }
    var bytes = Data(repeating: 0, count: leadingOnes)
    bytes.append(contentsOf: result.reversed())
    self = bytes
  }
}