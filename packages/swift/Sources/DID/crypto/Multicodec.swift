import Foundation

private let secp256k1PubPrefix = Data([0xe7, 0x01])

enum MulticodecError: Error {
  case unsupported
  case reject
  case short
}

func addMulticodecPrefix(_ raw: Data, codec: UInt8 = 0xe7) throws -> Data {
  guard codec == 0xe7 else { throw MulticodecError.unsupported }
  var out = Data(capacity: secp256k1PubPrefix.count + raw.count)
  out.append(secp256k1PubPrefix)
  out.append(raw)
  return out
}

func removeMulticodecPrefix(_ decoded: Data) throws -> Data {
  guard decoded.count >= 2 else { throw MulticodecError.short }
  guard decoded[0] == 0xe7, decoded[1] == 0x01 else { throw MulticodecError.reject }
  return decoded.subdata(in: 2..<decoded.count)
}