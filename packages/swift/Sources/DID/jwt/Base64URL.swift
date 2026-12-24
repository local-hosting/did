import Foundation

public func base64UrlEncode(_ data: Data) -> String {
  data.base64EncodedString()
    .replacingOccurrences(of: "+", with: "-")
    .replacingOccurrences(of: "/", with: "_")
    .replacingOccurrences(of: "=", with: "")
}

public func base64UrlDecode(_ string: String) -> Data? {
  // Strict base64url: reject standard base64 alphabet and padding in the input.
  if string.contains("+") || string.contains("/") || string.contains("=") {
    return nil
  }
  var base64 = string
    .replacingOccurrences(of: "-", with: "+")
    .replacingOccurrences(of: "_", with: "/")
  let pad = (4 - (base64.count % 4)) % 4
  if pad > 0 { base64 += String(repeating: "=", count: pad) }
  return Data(base64Encoded: base64)
}