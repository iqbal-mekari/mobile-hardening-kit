import CryptoKit
import Foundation

/// The exact JSON text of a report map and its digest.
struct ReportPayload {
  let json: String
  let sha256: String

  init(_ map: [String: Any]) throws {
    // `data(withJSONObject:)` raises an Objective-C exception for values it cannot encode.
    guard JSONSerialization.isValidJSONObject(map),
      let data = try? JSONSerialization.data(
        withJSONObject: map, options: [.sortedKeys, .withoutEscapingSlashes])
    else { throw IntegrityReportError.payloadEncodingFailed }
    json = String(decoding: data, as: UTF8.self)
    sha256 = Self.base64URL(Data(SHA256.hash(data: data)))
  }

  /// Accepts nil or `[A-Za-z0-9_-]{16,128}`.
  static func validate(challenge: String?) throws {
    guard let bytes = challenge?.utf8 else { return }
    guard (16...128).contains(bytes.count), bytes.allSatisfy(isBase64URLByte) else {
      throw IntegrityReportError.invalidChallenge
    }
  }

  private static func isBase64URLByte(_ byte: UInt8) -> Bool {
    switch byte {
    case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
      UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "-"), UInt8(ascii: "_"):
      return true
    default: return false
    }
  }

  private static func base64URL(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }
}
