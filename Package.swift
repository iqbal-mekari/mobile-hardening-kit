// swift-tools-version:5.5
import PackageDescription

// Flutter's pod compiles the same core from kit/ios/Classes/Core.
let package = Package(
  name: "MobileHardeningKit",
  platforms: [.iOS(.v15)],
  products: [
    .library(name: "MobileHardeningKit", targets: ["MobileHardeningKit"])
  ],
  targets: [
    .target(
      name: "MobileHardeningKit",
      path: "kit/ios/Classes/Core",
      resources: [.copy("PrivacyInfo.xcprivacy")]
    ),
    .testTarget(
      name: "MobileHardeningKitTests",
      dependencies: ["MobileHardeningKit"],
      path: "kit/ios/Tests/MobileHardeningKitTests"
    ),
  ]
)
