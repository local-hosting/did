import XCTest

private struct CryptoParityVectors: Decodable {
    let schema: String
    let curve: String
    let hash: String
    let wireDomains: WireDomains

    struct WireDomains: Decodable {
        let signingKeyHkdfSalt: String
        let ecdhAesGcmHkdfSalt: String
    }
}

final class CryptoParityFixtureTests: XCTestCase {
    func testFixtureLoadsWithExpectedSchema() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "crypto-parity-vectors", withExtension: "json"))
        let data = try Data(contentsOf: url)
        let fixture = try JSONDecoder().decode(CryptoParityVectors.self, from: data)
        XCTAssertEqual(fixture.schema, "identity-crypto-parity-v1")
        XCTAssertEqual(fixture.curve, "secp256k1")
        XCTAssertEqual(fixture.hash, "sha256")
        XCTAssertFalse(fixture.wireDomains.signingKeyHkdfSalt.isEmpty)
        XCTAssertFalse(fixture.wireDomains.ecdhAesGcmHkdfSalt.isEmpty)
    }

    func testCryptoParityAssertionsPendingSwiftPort() throws {
        throw XCTSkip("Byte-level crypto parity runs in @local-hosting/did/packages/js until Swift crypto lands in Did.")
    }
}