import DID
import Foundation
import Testing

@Suite("splitSecret / combineShares")
struct ShamirTests {
  private let secret = Data("member-entropy-16".utf8)

  @Test("round-trips a 2-of-3 split from any two shares")
  func roundTripTwoOfThree() throws {
    let shares = try splitSecret(secret: secret, threshold: 2, shareCount: 3)
    #expect(shares.count == 3)
    #expect(shares.map(\.index).sorted() == [1, 2, 3])
    #expect(try combineShares([shares[0], shares[1]]) == secret)
    #expect(try combineShares([shares[0], shares[2]]) == secret)
    #expect(try combineShares([shares[1], shares[2]]) == secret)
  }

  @Test("rejects combine when fewer than threshold shares are present")
  func rejectsBelowThreshold() throws {
    let shares = try splitSecret(secret: secret, threshold: 2, shareCount: 3)
    #expect(throws: (any Error).self) {
      try combineShares([shares[0]])
    }
  }

  @Test("combines shares whose values are Data slices")
  func combinesSlicedValues() throws {
    let shares = try splitSecret(secret: secret, threshold: 2, shareCount: 2).map { share in
      ShamirShare(index: share.index, threshold: share.threshold, value: (Data([9, 9]) + share.value).dropFirst(2))
    }
    #expect(try combineShares(shares) == secret)
  }

  @Test("combines the golden share fixture")
  func combinesGoldenFixture() throws {
    let url = Bundle.module.url(forResource: "shamir-parity.vectors", withExtension: "json")
    #expect(url != nil)
    let data = try Data(contentsOf: url!)
    let json = try JSONSerialization.jsonObject(with: data) as! [String: Any]
    #expect(json["schema"] as? String == "shamir-parity-v1")
    let secretHex = json["secretHex"] as! String
    let combineIndexes = json["combineIndexes"] as! [Int]
    let shareRows = json["shares"] as! [[String: Any]]
    let selected = shareRows.compactMap { row -> ShamirShare? in
      let index = row["index"] as! Int
      guard combineIndexes.contains(index) else { return nil }
      return ShamirShare(
        index: index,
        threshold: row["threshold"] as! Int,
        value: Data(hexString: row["valueHex"] as! String)!
      )
    }
    #expect(try combineShares(selected).hexString == secretHex)
  }
}
