import Did
import XCTest

final class DisplayTests: XCTestCase {
  func testBuiltinAliasDeterministic() throws {
    let lists: AliasWordTriplet = (["alpha", "bravo"], ["charlie", "delta"], ["echo", "foxtrot"])
    let a = try generateAliasFromTriplet("seed", wordlists: lists)
    let b = try generateAliasFromTriplet("seed", wordlists: lists)
    XCTAssertEqual(a, b)
    XCTAssertEqual(a.split(separator: "-").count, 3)
  }

  func testColorFromDidSeed() {
    let color = colorFromDidSeed("abc123")
    XCTAssertTrue(color.hasPrefix("#"))
    XCTAssertEqual(color.count, 7)
  }
}