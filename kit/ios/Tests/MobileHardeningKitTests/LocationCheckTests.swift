import CoreLocation
import XCTest

@testable import MobileHardeningKit

final class LocationCheckTests: XCTestCase {
  private let kit = MobileHardeningKit(probe: FakeProbe(), secureContainer: FakeSecureContainer())

  // Public `CLLocation` initialisers always attach source information and can drop the accessory
  // flag, so the absent and accessory cases go through `assessLocationSource`.
  private func location(simulated: Bool) -> CLLocation {
    CLLocation(
      coordinate: CLLocationCoordinate2D(latitude: 12.5, longitude: 34.5), altitude: 0,
      horizontalAccuracy: 1, verticalAccuracy: 1, course: 0, courseAccuracy: 1, speed: 0,
      speedAccuracy: 1, timestamp: Date(),
      sourceInfo: CLLocationSourceInformation(
        softwareSimulationState: simulated, andExternalAccessoryState: false))
  }

  func testMissingSourceInformationIsUnavailable() {
    let check = MobileHardeningKit.assessLocationSource(nil)
    XCTAssertEqual(check.id, "ios.location.simulated")
    XCTAssertEqual(check.outcome, .unavailable)
    XCTAssertEqual(check.reason, "source_information_absent")
    XCTAssertTrue(check.evidence.isEmpty)
  }

  func testHostSuppliedLocationUsesItsSimulationFlag() {
    for simulated in [true, false] {
      let check = kit.checkLocation(location(simulated: simulated))
      XCTAssertEqual(check.outcome, simulated ? .observed : .notDetected)
      XCTAssertEqual(Set(check.evidence.keys), ["producedByAccessory"])
    }
  }

  func testSimulationAndAccessoryFlags() {
    for simulated in [true, false] {
      for accessory in [true, false] {
        let check = MobileHardeningKit.assessLocationSource(
          CLLocationSourceInformation(
            softwareSimulationState: simulated, andExternalAccessoryState: accessory))
        XCTAssertEqual(check.id, "ios.location.simulated")
        XCTAssertEqual(check.outcome, simulated ? .observed : .notDetected)
        XCTAssertEqual(
          check.reason, simulated ? "simulated_by_software" : "simulation_flag_clear")
        XCTAssertEqual(Set(check.evidence.keys), ["producedByAccessory"])
        XCTAssertEqual(check.evidence["producedByAccessory"] as? Bool, accessory)
      }
    }
  }
}
