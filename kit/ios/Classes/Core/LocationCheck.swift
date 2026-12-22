import CoreLocation

/// Assesses a location the host app already obtained. The kit never requests permission, never
/// starts location updates, and never returns or logs coordinates.
extension MobileHardeningKit {
  /// Reads only `CLLocation.sourceInformation`. The result is a report-only heuristic: the system
  /// supplies the flags, injected code can alter them, and a clear flag does not prove that the
  /// location is real. Pass the object Core Location delivered: a `CLLocation` rebuilt from
  /// coordinates does not carry the original flags and can read as clear.
  public func checkLocation(_ location: CLLocation) -> IntegrityCheck {
    Self.assessLocationSource(location.sourceInformation)
  }

  static func assessLocationSource(_ source: CLLocationSourceInformation?) -> IntegrityCheck {
    let id = "ios.location.simulated"
    guard let source else {
      return IntegrityCheck(id: id, outcome: .unavailable, reason: "source_information_absent")
    }
    let simulated = source.isSimulatedBySoftware
    return IntegrityCheck(
      id: id, outcome: simulated ? .observed : .notDetected,
      reason: simulated ? "simulated_by_software" : "simulation_flag_clear",
      evidence: ["producedByAccessory": source.isProducedByAccessory])
  }
}
