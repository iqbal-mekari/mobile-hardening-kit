/// Opt-in protection against interaction attacks (overlays, obscured touches,
/// and third-party accessibility services). Every option is independent and
/// disabled by default.
class InteractionProtection {
  const InteractionProtection({
    this.hideOverlays = false,
    this.filterObscuredTouches = false,
    this.restrictAccessibility = false,
  });

  /// Protection with every option disabled; clears earlier requests.
  static const off = InteractionProtection();

  /// Hide non-system overlay windows drawn over the app. Android 12+ (API 31).
  final bool hideOverlays;

  /// Drop touches received while another window obscures the app window.
  /// Android only.
  final bool filterObscuredTouches;

  /// Mark the window content as accessibility data sensitive, which limits it
  /// to declared accessibility tools. Android 14+ (API 34); injected gestures
  /// are blocked from API 36. Screenshots taken by a service are not blocked;
  /// combine it with `ScreenProtection.blockCapture`.
  final bool restrictAccessibility;

  Map<String, Object?> toMap() => <String, Object?>{
    'hideOverlays': hideOverlays,
    'filterObscuredTouches': filterObscuredTouches,
    'restrictAccessibility': restrictAccessibility,
  };

  @override
  bool operator ==(Object other) =>
      other is InteractionProtection &&
      hideOverlays == other.hideOverlays &&
      filterObscuredTouches == other.filterObscuredTouches &&
      restrictAccessibility == other.restrictAccessibility;

  @override
  int get hashCode =>
      Object.hash(hideOverlays, filterObscuredTouches, restrictAccessibility);
}

/// What the platform actually applied for an [InteractionProtection] request.
class InteractionProtectionState {
  InteractionProtectionState({
    required this.overlaysHidden,
    required this.obscuredTouchesFiltered,
    required this.accessibilityRestricted,
    List<String> unavailable = const <String>[],
  }) : unavailable = List<String>.unmodifiable(unavailable);

  /// Strictly decodes the native reply. Unknown keys are ignored; a missing or
  /// mistyped key throws [FormatException].
  factory InteractionProtectionState.fromMap(Map<Object?, Object?> map) {
    bool flag(String key) {
      final value = map[key];
      if (value is bool) return value;
      throw FormatException(
        'Invalid interaction protection field "$key": $value',
      );
    }

    final rawUnavailable = map['unavailable'];
    if (rawUnavailable is! List || rawUnavailable.any((e) => e is! String)) {
      throw FormatException(
        'Invalid interaction protection field "unavailable": $rawUnavailable',
      );
    }
    return InteractionProtectionState(
      overlaysHidden: flag('overlaysHidden'),
      obscuredTouchesFiltered: flag('obscuredTouchesFiltered'),
      accessibilityRestricted: flag('accessibilityRestricted'),
      unavailable: rawUnavailable.cast<String>(),
    );
  }

  /// The window asks the system to hide overlays. An app cannot see whether the
  /// system did; use `filterObscuredTouches` as well.
  final bool overlaysHidden;
  final bool obscuredTouchesFiltered;

  /// Can be `true` when only `filterObscuredTouches` was requested: Android 14+
  /// treats a view that filters obscured touches as accessibility data
  /// sensitive.
  final bool accessibilityRestricted;

  /// `<option>:<reason>` entries for requested options the platform could not
  /// apply. Unmodifiable.
  final List<String> unavailable;

  @override
  bool operator ==(Object other) =>
      other is InteractionProtectionState &&
      overlaysHidden == other.overlaysHidden &&
      obscuredTouchesFiltered == other.obscuredTouchesFiltered &&
      accessibilityRestricted == other.accessibilityRestricted &&
      _listEquals(unavailable, other.unavailable);

  @override
  int get hashCode => Object.hash(
    overlaysHidden,
    obscuredTouchesFiltered,
    accessibilityRestricted,
    Object.hashAll(unavailable),
  );

  static bool _listEquals(List<String> a, List<String> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }
}
