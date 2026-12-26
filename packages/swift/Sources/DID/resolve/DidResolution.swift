import Foundation

public struct VerificationMethod: Codable, Sendable, Equatable {
  public var id: String
  public var type: String
  public var controller: String
  public var publicKeyJwk: JWK?
  public var publicKeyMultibase: String?

  public init(id: String, type: String, controller: String, publicKeyJwk: JWK? = nil, publicKeyMultibase: String? = nil) {
    self.id = id
    self.type = type
    self.controller = controller
    self.publicKeyJwk = publicKeyJwk
    self.publicKeyMultibase = publicKeyMultibase
  }
}

public struct DidDocument: Codable, Sendable, Equatable {
  public var context: String?
  public var id: String
  public var controller: String?
  public var verificationMethod: [VerificationMethod]?
  public var authentication: [String]?
  public var assertionMethod: [String]?

  enum CodingKeys: String, CodingKey {
    case context = "@context"
    case id, controller, verificationMethod, authentication, assertionMethod
  }

  public init(
    context: String? = didContextV1,
    id: String,
    controller: String? = nil,
    verificationMethod: [VerificationMethod]? = nil,
    authentication: [String]? = nil,
    assertionMethod: [String]? = nil
  ) {
    self.context = context
    self.id = id
    self.controller = controller
    self.verificationMethod = verificationMethod
    self.authentication = authentication
    self.assertionMethod = assertionMethod
  }
}

public struct DidResolutionMetadata: Codable, Sendable, Equatable {
  public var contentType: String?
  public var error: String?
  public var errorMessage: String?

  public init(contentType: String? = nil, error: String? = nil, errorMessage: String? = nil) {
    self.contentType = contentType
    self.error = error
    self.errorMessage = errorMessage
  }
}

public struct DidDocumentMetadata: Codable, Sendable, Equatable {
  public var created: String?
  public var updated: String?

  public init(created: String? = nil, updated: String? = nil) {
    self.created = created
    self.updated = updated
  }
}

public struct DidResolutionResult: Codable, Sendable, Equatable {
  public var didDocument: DidDocument?
  public var didResolutionMetadata: DidResolutionMetadata
  public var didDocumentMetadata: DidDocumentMetadata

  public init(
    didDocument: DidDocument?,
    didResolutionMetadata: DidResolutionMetadata,
    didDocumentMetadata: DidDocumentMetadata = DidDocumentMetadata()
  ) {
    self.didDocument = didDocument
    self.didResolutionMetadata = didResolutionMetadata
    self.didDocumentMetadata = didDocumentMetadata
  }

  public static func failure(_ error: String, _ errorMessage: String? = nil) -> DidResolutionResult {
    DidResolutionResult(didDocument: nil, didResolutionMetadata: DidResolutionMetadata(error: error, errorMessage: errorMessage))
  }

  /// Single-key document (`#key-1`) used by key, jwk, and entity-signing methods.
  static func singleKey(did: String, method: VerificationMethod) -> DidResolutionResult {
    DidResolutionResult(
      didDocument: DidDocument(
        id: did,
        controller: did,
        verificationMethod: [method],
        authentication: [method.id],
        assertionMethod: [method.id]
      ),
      didResolutionMetadata: DidResolutionMetadata(contentType: "application/did+json")
    )
  }
}

public let didContextV1 = "https://www.w3.org/ns/did/v1"

/// A DID method driver (parity with JS `DidMethod`).
public protocol DidMethod: Sendable {
  var methodNames: [String] { get }
  func resolve(_ did: String) async -> DidResolutionResult
}
