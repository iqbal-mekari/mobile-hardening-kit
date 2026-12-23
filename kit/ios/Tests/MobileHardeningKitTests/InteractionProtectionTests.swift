import XCTest

@testable import MobileHardeningKit

final class InteractionProtectionTests: XCTestCase {
  func testRequestedOptionsAreUnavailableAndNothingIsApplied() {
    let kit = MobileHardeningKit(probe: FakeProbe(), secureContainer: FakeSecureContainer())
    XCTAssertEqual(kit.interactionProtectionState, .off)

    let all = InteractionProtection(
      hideOverlays: true, filterObscuredTouches: true, restrictAccessibility: true)
    let state = kit.setInteractionProtection(all)
    XCTAssertEqual(
      state,
      InteractionProtectionState(
        overlaysHidden: false, obscuredTouchesFiltered: false, accessibilityRestricted: false,
        unavailable: [
          "hideOverlays:platform", "filterObscuredTouches:platform",
          "restrictAccessibility:platform",
        ]))
    XCTAssertEqual(kit.interactionProtectionState, state)
    XCTAssertEqual(kit.screenProtectionState, .off)

    XCTAssertEqual(
      kit.setInteractionProtection(InteractionProtection(filterObscuredTouches: true)).unavailable,
      ["filterObscuredTouches:platform"])
    XCTAssertEqual(kit.setInteractionProtection(.off), .off)
  }

  func testStateMapUsesTheSharedKeys() {
    let map = InteractionProtectionState(
      overlaysHidden: true, obscuredTouchesFiltered: false, accessibilityRestricted: true,
      unavailable: ["x:y"]
    ).toMap()
    XCTAssertEqual(map.count, 4)
    XCTAssertEqual(map["overlaysHidden"] as? Bool, true)
    XCTAssertEqual(map["obscuredTouchesFiltered"] as? Bool, false)
    XCTAssertEqual(map["accessibilityRestricted"] as? Bool, true)
    XCTAssertEqual(map["unavailable"] as? [String], ["x:y"])
  }
}
