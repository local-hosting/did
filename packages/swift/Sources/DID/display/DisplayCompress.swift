import Foundation

enum DisplayCompressError: Error {
  case fewBytes
  case emptySegments
}

func compressDisplayBytes(_ bytes: [UInt8], target: Int) throws -> [Int] {
  let length = bytes.count
  guard target <= length else { throw DisplayCompressError.fewBytes }
  let segSize = length / target
  var segments: [[UInt8]] = []
  for i in stride(from: 0, to: segSize * target, by: segSize) {
    segments.append(Array(bytes[i ..< i + segSize]))
  }
  guard !segments.isEmpty else { throw DisplayCompressError.emptySegments }
  var last = segments[segments.count - 1]
  last.append(contentsOf: bytes[target * segSize ..< length])
  segments[segments.count - 1] = last
  return segments.map { $0.reduce(0) { $0 ^ Int($1) } }
}