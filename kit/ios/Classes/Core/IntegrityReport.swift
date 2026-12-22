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

public struct IntegrityReport {
  public let observedAt: Date
  public let signals: [HardeningSignal]
  public let checks: [IntegrityCheck]

  public var dictionary: [String: Any] {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return [
      "schema": "mhk/integrity-report@1", "observedAt": formatter.string(from: observedAt),
      "signals": signals.map(\.dictionary), "checks": checks.map(\.dictionary),
    ]
  }
}
enum IntegrityReportError: Error, Equatable { case invalidBaseline, reportBusy, reportCancelled }
