import Foundation

/// JSON value in a JWT header or payload (`Record<string, unknown>` parity with JS).
public enum JwtJSONValue: Sendable, Equatable {
  case string(String)
  case number(Double)
  case bool(Bool)
  case array([JwtJSONValue])
  case object([String: JwtJSONValue])
  case null
}

extension JwtJSONValue {
  public var stringValue: String? {
    if case .string(let value) = self { return value }
    return nil
  }

  public var intValue: Int? {
    guard case .number(let value) = self, value.isFinite else { return nil }
    guard value.rounded() == value, value >= Double(Int.min), value <= Double(Int.max) else { return nil }
    return Int(value)
  }

  public var arrayValue: [JwtJSONValue]? {
    if case .array(let values) = self { return values }
    return nil
  }

  public init?(any: Any) {
    switch any {
    case let value as String:
      self = .string(value)
    case let value as Bool:
      self = .bool(value)
    case let value as Int:
      self = .number(Double(value))
    case let value as Double:
      self = .number(value)
    case let value as NSNumber:
      if CFGetTypeID(value) == CFBooleanGetTypeID() {
        self = .bool(value.boolValue)
      } else {
        self = .number(value.doubleValue)
      }
    case let value as [Any]:
      guard let items = Self.mapArray(value) else { return nil }
      self = .array(items)
    case let value as [String: Any]:
      guard let object = Self.mapObject(value) else { return nil }
      self = .object(object)
    case _ as NSNull:
      self = .null
    default:
      return nil
    }
  }

  public func toJSONObject() -> Any {
    switch self {
    case .string(let value):
      return value
    case .number(let value):
      return value
    case .bool(let value):
      return value
    case .array(let values):
      return values.map { $0.toJSONObject() }
    case .object(let fields):
      return fields.mapValues { $0.toJSONObject() }
    case .null:
      return NSNull()
    }
  }

  static func mapArray(_ values: [Any]) -> [JwtJSONValue]? {
    let mapped = values.compactMap { JwtJSONValue(any: $0) }
    return mapped.count == values.count ? mapped : nil
  }

  static func mapObject(_ fields: [String: Any]) -> [String: JwtJSONValue]? {
    var mapped: [String: JwtJSONValue] = [:]
    mapped.reserveCapacity(fields.count)
    for (key, value) in fields {
      guard let json = JwtJSONValue(any: value) else { return nil }
      mapped[key] = json
    }
    return mapped
  }
}

public func jwtClaimsFromJSONObject(_ object: [String: Any]) -> [String: JwtJSONValue]? {
  JwtJSONValue.mapObject(object)
}

public func jwtHeaderFromJSONObject(_ object: [String: Any]) -> [String: JwtJSONValue]? {
  jwtClaimsFromJSONObject(object)
}

extension Dictionary where Key == String, Value == JwtJSONValue {
  public func jwtString(_ key: String) -> String? {
    self[key]?.stringValue
  }

  public func jwtInt(_ key: String) -> Int? {
    self[key]?.intValue
  }

  public func jwtStringArray(_ key: String) -> [String]? {
    guard let values = self[key]?.arrayValue else { return nil }
    let strings = values.compactMap(\.stringValue)
    return strings.count == values.count ? strings : nil
  }

  public func toJSONObject() -> [String: Any] {
    mapValues { $0.toJSONObject() }
  }
}