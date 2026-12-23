import Foundation

/// Requested protection against overlays and injected touches. Every option is opt-in and off by
/// default. The options exist for API parity with Android; iOS supports none of them.
///
/// - `hideOverlays`: hides overlay windows of other apps (Android 12 and later).
/// - `filterObscuredTouches`: drops touches that arrive while another window covers the app
///   (Android).
/// - `restrictAccessibility`: limits accessibility services that are not accessibility tools
///   (Android 14 and later).
public struct InteractionProtection: Equatable {
  public var hideOverlays: Bool
  public var filterObscuredTouches: Bool
  public var restrictAccessibility: Bool

  /// No protection.
  public static let off = InteractionProtection()

  public init(
    hideOverlays: Bool = false, filterObscuredTouches: Bool = false,
    restrictAccessibility: Bool = false
  ) {
    self.hideOverlays = hideOverlays
    self.filterObscuredTouches = filterObscuredTouches
    self.restrictAccessibility = restrictAccessibility
  }
}

/// Protection the platform actually applied for an `InteractionProtection` request.
public struct InteractionProtectionState: Equatable {
  public let overlaysHidden: Bool
  public let obscuredTouchesFiltered: Bool
  public let accessibilityRestricted: Bool
  /// `<option>:<reason>` entries for requested options that could not be applied. The reason is
  /// always `platform` on iOS.
  public let unavailable: [String]

  /// Nothing applied and nothing requested.
  public static let off = InteractionProtectionState(
    overlaysHidden: false, obscuredTouchesFiltered: false, accessibilityRestricted: false,
    unavailable: [])

  public init(
    overlaysHidden: Bool, obscuredTouchesFiltered: Bool, accessibilityRestricted: Bool,
    unavailable: [String]
  ) {
    self.overlaysHidden = overlaysHidden
    self.obscuredTouchesFiltered = obscuredTouchesFiltered
    self.accessibilityRestricted = accessibilityRestricted
    self.unavailable = unavailable
  }

  /// The iOS answer to `request`: nothing applied, every requested option unavailable.
  init(unsupported request: InteractionProtection) {
    let options = [
      ("hideOverlays", request.hideOverlays),
      ("filterObscuredTouches", request.filterObscuredTouches),
      ("restrictAccessibility", request.restrictAccessibility),
    ]
    self.init(
      overlaysHidden: false, obscuredTouchesFiltered: false, accessibilityRestricted: false,
      unavailable: options.filter(\.1).map { "\($0.0):platform" })
  }

  /// The map shape shared with the Flutter channel and the Android core.
  public func toMap() -> [String: Any] {
    [
      "overlaysHidden": overlaysHidden,
      "obscuredTouchesFiltered": obscuredTouchesFiltered,
      "accessibilityRestricted": accessibilityRestricted,
      "unavailable": unavailable,
    ]
  }
}
