import Foundation

/// JSON values suitable for JWT payloads (`Sendable`, no `Any`).
public enum JSONValue: Sendable, Equatable {
  case null
  case bool(Bool)
  case int(Int)
  case double(Double)
  case string(String)
  case array([JSONValue])
  case object([String: JSONValue])
}

extension JSONValue {
  public init?(jsonObject: Any) {
    switch jsonObject {
    case is NSNull:
      self = .null
    case let value as String:
      self = .string(value)
    case let value as Bool:
      self = .bool(value)
    case let number as NSNumber:
      if CFGetTypeID(number) == CFBooleanGetTypeID() {
        self = .bool(number.boolValue)
      } else if number.doubleValue.rounded() == number.doubleValue,
                number.doubleValue <= Double(Int.max),
                number.doubleValue >= Double(Int.min)
      {
        self = .int(number.intValue)
      } else {
        self = .double(number.doubleValue)
      }
    case let dict as [String: Any]:
      var object: [String: JSONValue] = [:]
      object.reserveCapacity(dict.count)
      for (key, value) in dict {
        guard let nested = JSONValue(jsonObject: value) else { return nil }
        object[key] = nested
      }
      self = .object(object)
    case let list as [Any]:
      var array: [JSONValue] = []
      array.reserveCapacity(list.count)
      for value in list {
        guard let nested = JSONValue(jsonObject: value) else { return nil }
        array.append(nested)
      }
      self = .array(array)
    default:
      return nil
    }
  }

  public var asString: String? {
    guard case .string(let value) = self else { return nil }
    return value
  }

  public var asInt: Int? {
    guard case .int(let value) = self else { return nil }
    return value
  }

  /// Homogeneous string array (e.g. JWT `scopes` claim).
  public var asStringArray: [String]? {
    guard case .array(let values) = self else { return nil }
    var strings: [String] = []
    strings.reserveCapacity(values.count)
    for value in values {
      guard case .string(let string) = value else { return nil }
      strings.append(string)
    }
    return strings
  }
}

public func jwtJSONDictionary(from json: [String: Any]) -> [String: JSONValue]? {
  var payload: [String: JSONValue] = [:]
  payload.reserveCapacity(json.count)
  for (key, value) in json {
    guard let nested = JSONValue(jsonObject: value) else { return nil }
    payload[key] = nested
  }
  return payload
}