import Foundation

public enum BaselineFixture {
  public static let loadedImagePath = "Frameworks/BaselineFixture.framework/BaselineFixture"

  public static func keepLoaded() -> String { loadedImagePath }
}
