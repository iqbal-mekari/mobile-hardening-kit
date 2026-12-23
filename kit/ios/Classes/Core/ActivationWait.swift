import UIKit

/// A pending wait for the app to become active; `cancel()` ends it silently and is idempotent.
/// Main thread only.
protocol ActivationWait: AnyObject {
  func cancel()
}

/// Calls `onEnd` once: when the app becomes active, when it enters the background, or after
/// `limit` seconds. Holds no observer or timer afterwards.
final class SystemActivationWait: ActivationWait {
  private let center: NotificationCenter
  private var observers: [NSObjectProtocol] = []
  private var timer: Timer?
  private var onEnd: (() -> Void)?

  init(
    limit: TimeInterval, center: NotificationCenter = .default, onEnd: @escaping () -> Void
  ) {
    self.center = center
    self.onEnd = onEnd
    observers = [
      UIApplication.didBecomeActiveNotification, UIApplication.didEnterBackgroundNotification,
    ].map { name in
      center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in self?.end() }
    }
    let timer = Timer(timeInterval: limit, repeats: false) { [weak self] _ in self?.end() }
    RunLoop.main.add(timer, forMode: .common)
    self.timer = timer
  }

  deinit {
    cancel()
  }

  func cancel() {
    onEnd = nil
    timer?.invalidate()
    timer = nil
    observers.forEach(center.removeObserver)
    observers.removeAll()
  }

  private func end() {
    let onEnd = self.onEnd
    cancel()
    onEnd?()
  }
}

extension SystemProbe {
  /// A scene-based app also reports `.background` while it launches, before its first scene
  /// connects. That is not a background app, so a connected scene is required.
  static func isInBackground(state: UIApplication.State, hasScene: Bool) -> Bool {
    state == .background && hasScene
  }

  func waitForActivation(limit: TimeInterval, _ onEnd: @escaping () -> Void) -> ActivationWait {
    SystemActivationWait(limit: limit, onEnd: onEnd)
  }
}
