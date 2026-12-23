import Foundation

public struct IntegrityBaseline {
  public let androidInstallerPackages: Set<String>
  public let androidNativeLibraryDigests: [String: String]
  public let iosBundledImages: Set<String>
  /// Apple team identifiers allowed to sign the app (10 characters each, at most 8).
  public let iosTeamIdentifiers: Set<String>

  public init(
    androidInstallerPackages: Set<String> = [],
    androidNativeLibraryDigests: [String: String] = [:],
    iosBundledImages: Set<String> = [],
    iosTeamIdentifiers: Set<String> = []
  ) {
    self.androidInstallerPackages = androidInstallerPackages
    self.androidNativeLibraryDigests = androidNativeLibraryDigests
    self.iosBundledImages = iosBundledImages
    self.iosTeamIdentifiers = iosTeamIdentifiers
  }

  func validate() throws {
    let libraryPattern = "^lib/[A-Za-z0-9_-]+/lib(app|flutter)\\.so$"
    let digestPattern = "^[A-Fa-f0-9]{2}(:?[A-Fa-f0-9]{2}){31}$"
    guard androidInstallerPackages.count <= 16,
      androidInstallerPackages.allSatisfy({
        $0.range(of: "^[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+$", options: .regularExpression) != nil
      }),
      androidNativeLibraryDigests.count <= 16,
      androidNativeLibraryDigests.allSatisfy({
        $0.key.range(of: libraryPattern, options: .regularExpression) != nil
          && $0.value.range(of: digestPattern, options: .regularExpression) != nil
      }),
      iosBundledImages.count <= 256,
      iosBundledImages.allSatisfy({ BundledImageAssessment.isValidRelativePath($0) }),
      iosTeamIdentifiers.count <= 8,
      iosTeamIdentifiers.allSatisfy({ SigningIdentityAssessment.isValidTeamIdentifier($0) })
    else { throw IntegrityReportError.invalidBaseline }
  }
}

public enum IntegrityCheckOutcome: String {
  case observed
  case notDetected = "not_detected"
  case unsupported
  case notConfigured = "not_configured"
  case unavailable, error
}

public struct IntegrityCheck {
  public let id: String
  public let outcome: IntegrityCheckOutcome
  public let reason: String
  public let evidence: [String: Any]

  public init(
    id: String, outcome: IntegrityCheckOutcome, reason: String, evidence: [String: Any] = [:]
  ) {
    self.id = id
    self.outcome = outcome
    self.reason = reason
    self.evidence = evidence
  }

  public var dictionary: [String: Any] {
    ["id": id, "outcome": outcome.rawValue, "reason": reason, "evidence": evidence]
  }
}

/// The findings of one `report` call, with a digest that binds them to an attestation token.
///
/// The digest and challenge stop replay and changes in transit. They do not prove that the findings
/// are true: a hooked app can hash false findings.
public struct IntegrityReport {
  public let observedAt: Date
  public let signals: [HardeningSignal]
  public let checks: [IntegrityCheck]
  /// The caller's challenge; nil when none was supplied.
  public let challenge: String?
  /// `dictionary` as JSON with sorted keys, so equal reports have equal payloads.
  public let payload: String
  /// Unpadded base64url SHA-256 of the UTF-8 bytes of `payload` (43 characters). The decoded
  /// 32 bytes can be used as the App Attest `clientDataHash`.
  public let payloadSha256: String
  /// The report map: the content of `payload`, without `payload` and `payloadSha256`.
  public let dictionary: [String: Any]

  init(
    observedAt: Date, signals: [HardeningSignal], checks: [IntegrityCheck],
    challenge: String? = nil
  ) throws {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    var map: [String: Any] = [
      "schema": "mhk/integrity-report@1", "observedAt": formatter.string(from: observedAt),
      "signals": signals.map(\.dictionary), "checks": checks.map(\.dictionary),
    ]
    map["challenge"] = challenge
    let encoded = try ReportPayload(map)
    self.observedAt = observedAt
    self.signals = signals
    self.checks = checks
    self.challenge = challenge
    payload = encoded.json
    payloadSha256 = encoded.sha256
    dictionary = map
  }

  /// The Flutter channel reply: the report map plus `payload` and `payloadSha256`.
  var channelReply: [String: Any] {
    dictionary.merging(["payload": payload, "payloadSha256": payloadSha256]) { $1 }
  }
}

/// Failures delivered by `MobileHardeningKit.report(baseline:challenge:completion:)`.
public enum IntegrityReportError: Error, Equatable {
  case invalidBaseline, invalidChallenge, reportBusy, reportCancelled
  /// The findings could not be encoded as JSON.
  case payloadEncodingFailed
}
