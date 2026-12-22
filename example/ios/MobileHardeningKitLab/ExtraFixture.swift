import Foundation

public enum ExtraFixture {
  public static let loadedImagePath = "Frameworks/ExtraFixture.framework/ExtraFixture"

  public static func keepLoaded() -> String { loadedImagePath }
}
