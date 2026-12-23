import 'hardening_signal.dart';

enum IntegrityCheckOutcome {
  observed,
  notDetected,
  unsupported,
  notConfigured,
  unavailable,
  error,
}

const Map<String, IntegrityCheckOutcome> _outcomeFromWire =
    <String, IntegrityCheckOutcome>{
      'observed': IntegrityCheckOutcome.observed,
      'not_detected': IntegrityCheckOutcome.notDetected,
      'unsupported': IntegrityCheckOutcome.unsupported,
      'not_configured': IntegrityCheckOutcome.notConfigured,
      'unavailable': IntegrityCheckOutcome.unavailable,
      'error': IntegrityCheckOutcome.error,
    };

/// Check IDs of a report, in wire order. Both platforms send every ID.
const Set<String> _reportCheckIds = <String>{
  'android.signer.matches_expected',
  'android.install_source.matches_expected',
  'android.native_libraries.match_expected',
  'ios.bundled_images.match_expected',
  'android.debuggable',
  'android.app.virtual_host',
  'android.app.secondary_profile',
  'ios.signing_identity.matches_expected',
  'android.accessibility.control_risk',
  'android.signer.apk_consistent',
};

/// Check IDs returned only by `MobileHardeningKit.checkLocation`.
const Set<String> _locationCheckIds = <String>{
  'android.location.mock',
  'ios.location.simulated',
};

final RegExp _challenge = RegExp(r'^[A-Za-z0-9_-]{16,128}$');
final RegExp _payloadHash = RegExp(r'^[A-Za-z0-9_-]{43}$');
const int _maxPayloadLength = 262144;
final RegExp _nativeLibraryPath = RegExp(r'^lib/[^/]+/lib(?:app|flutter)\.so$');
final RegExp _sha256Digest = RegExp(r'^[0-9a-f]{64}$');
final RegExp _teamIdentifier = RegExp(r'^[A-Z0-9]{10}$');
final RegExp _installerPackage = RegExp(
  r'^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$',
);

/// Throws a [FormatException] unless [challenge] is null or 16 to 128
/// base64url characters. The message never contains the value.
void validateIntegrityChallenge(String? challenge) {
  if (challenge != null && !_challenge.hasMatch(challenge)) {
    throw const FormatException('invalid_challenge');
  }
}

class IntegrityBaseline {
  const IntegrityBaseline({
    this.androidInstallerPackages = const <String>{},
    this.androidNativeLibraryDigests = const <String, String>{},
    this.iosBundledImages = const <String>{},
    this.iosTeamIdentifiers = const <String>{},
  });

  final Set<String> androidInstallerPackages;
  final Map<String, String> androidNativeLibraryDigests;
  final Set<String> iosBundledImages;

  /// Apple team identifiers allowed to sign the app (10 characters each).
  final Set<String> iosTeamIdentifiers;

  Map<String, Object?> toMap() {
    if (androidInstallerPackages.length > 16 ||
        androidNativeLibraryDigests.length > 16 ||
        iosBundledImages.length > 256 ||
        iosTeamIdentifiers.length > 8) {
      throw const FormatException(
        'Integrity baseline exceeds collection limit',
      );
    }
    final installers = androidInstallerPackages.toList()..sort();
    final images = iosBundledImages.toList()..sort();
    final teams = iosTeamIdentifiers.toList()..sort();
    final digests = <String, String>{};
    for (final entry in androidNativeLibraryDigests.entries) {
      final key = entry.key;
      if (!_nativeLibraryPath.hasMatch(key)) {
        throw FormatException('Invalid native library entry: $key');
      }
      final digest = entry.value.replaceAll(':', '').toLowerCase();
      if (!_sha256Digest.hasMatch(digest)) {
        throw FormatException('Invalid SHA-256 digest for $key');
      }
      digests[key] = digest;
    }
    for (final package in installers) {
      if (package.length > 255 || !_installerPackage.hasMatch(package)) {
        throw FormatException('Invalid installer package: $package');
      }
    }
    for (final image in images) {
      if (image.isEmpty ||
          image.length > 512 ||
          image.startsWith('/') ||
          image
              .split('/')
              .any(
                (segment) =>
                    segment.isEmpty || segment == '.' || segment == '..',
              )) {
        throw FormatException('Invalid bundled image path: $image');
      }
    }
    for (final team in teams) {
      if (!_teamIdentifier.hasMatch(team)) {
        throw const FormatException('Invalid iOS team identifier');
      }
    }
    return <String, Object?>{
      'androidInstallerPackages': List<String>.unmodifiable(installers),
      'androidNativeLibraryDigests': Map<String, String>.unmodifiable(digests),
      'iosBundledImages': List<String>.unmodifiable(images),
      'iosTeamIdentifiers': List<String>.unmodifiable(teams),
    };
  }
}

class IntegrityCheck {
  IntegrityCheck({
    required this.id,
    required this.outcome,
    required this.reason,
    required Map<String, Object?> evidence,
  }) : evidence = _jsonMap(evidence, 0);

  IntegrityCheck._validated({
    required this.id,
    required this.outcome,
    required this.reason,
    required this.evidence,
  });

  final String id;
  final IntegrityCheckOutcome outcome;
  final String reason;
  final Map<String, Object> evidence;

  factory IntegrityCheck.fromMap(Map<Object?, Object?> map) {
    final id = map['id'];
    final rawOutcome = map['outcome'];
    final reason = map['reason'];
    final evidence = map['evidence'];
    if (id is! String ||
        !(_reportCheckIds.contains(id) || _locationCheckIds.contains(id)) ||
        rawOutcome is! String ||
        reason is! String ||
        evidence is! Map) {
      throw const FormatException('Malformed integrity check');
    }
    final outcome = _outcomeFromWire[rawOutcome];
    if (outcome == null) {
      throw FormatException('Unknown check outcome: $rawOutcome');
    }
    return IntegrityCheck._validated(
      id: id,
      outcome: outcome,
      reason: reason,
      evidence: _jsonMap(evidence, 0),
    );
  }
}

class IntegrityReport {
  IntegrityReport({
    required this.observedAt,
    required List<HardeningSignal> signals,
    required List<IntegrityCheck> checks,
    required this.payload,
    required this.payloadSha256,
    this.challenge,
  }) : signals = List<HardeningSignal>.unmodifiable(
         signals.map(
           (signal) => HardeningSignal(
             type: signal.type,
             observedAt: signal.observedAt,
             metadata: _jsonMap(signal.metadata, 0),
           ),
         ),
       ),
       checks = List<IntegrityCheck>.unmodifiable(checks);

  IntegrityReport._validated({
    required this.observedAt,
    required List<HardeningSignal> signals,
    required List<IntegrityCheck> checks,
    required this.payload,
    required this.payloadSha256,
    required this.challenge,
  }) : signals = List<HardeningSignal>.unmodifiable(signals),
       checks = List<IntegrityCheck>.unmodifiable(checks);

  final DateTime observedAt;
  final List<HardeningSignal> signals;
  final List<IntegrityCheck> checks;

  /// The server challenge this report was requested with, or null.
  final String? challenge;

  /// Exact JSON string of the native report (schema, observedAt, signals,
  /// checks, and challenge when supplied). Send these bytes to the server
  /// unchanged; re-encoding the other fields does not reproduce the hash.
  final String payload;

  /// Unpadded base64url SHA-256 of the UTF-8 bytes of [payload]. Usable as the
  /// Play Integrity `requestHash`; its decoded bytes are the App Attest
  /// `clientDataHash`.
  ///
  /// It binds the report to an attestation token and a server challenge, which
  /// stops replay and changes in transit. It does not prove the findings are
  /// true: a hooked app can hash false findings. This package only checks the
  /// format; the server must recompute the hash.
  final String payloadSha256;

  /// Strictly decodes the native reply. [challenge] is the requested one; the
  /// reply must carry exactly that value, or none when it is null.
  factory IntegrityReport.fromMap(
    Map<Object?, Object?> map, {
    String? challenge,
  }) {
    if (map['schema'] != 'mhk/integrity-report@1') {
      throw const FormatException('Unsupported integrity report schema');
    }
    final timestamp = map['observedAt'];
    if (timestamp is! String) {
      throw const FormatException('Missing report timestamp');
    }
    final observedAt = DateTime.tryParse(timestamp);
    if (observedAt == null || !observedAt.isUtc || !timestamp.endsWith('Z')) {
      throw const FormatException('Report timestamp must be UTC');
    }
    final rawSignals = map['signals'];
    final rawChecks = map['checks'];
    if (rawSignals is! List ||
        rawChecks is! List ||
        rawSignals.length > 11 ||
        rawChecks.length != _reportCheckIds.length) {
      throw const FormatException('Malformed integrity report collections');
    }
    final signals = <HardeningSignal>[];
    final signalTypes = <HardeningSignalType>{};
    for (final raw in rawSignals) {
      if (raw is! Map) {
        throw const FormatException('Malformed signal');
      }
      final signalMap = <Object?, Object?>{};
      raw.forEach((key, value) => signalMap[key] = value);
      final signal = HardeningSignal.fromMap(signalMap);
      if (!signalTypes.add(signal.type) ||
          !signal.observedAt.isUtc ||
          signal.observedAt.millisecondsSinceEpoch == 0 ||
          signalMap['observedAt'] is! String ||
          !(signalMap['observedAt'] as String).endsWith('Z')) {
        throw const FormatException('Invalid or duplicate signal');
      }
      final metadata = _jsonMap(signal.metadata, 0);
      signals.add(
        HardeningSignal(
          type: signal.type,
          observedAt: signal.observedAt,
          metadata: metadata,
        ),
      );
    }
    final checks = <IntegrityCheck>[];
    for (var index = 0; index < rawChecks.length; index++) {
      final raw = rawChecks[index];
      if (raw is! Map) {
        throw const FormatException('Malformed check');
      }
      final checkMap = <Object?, Object?>{};
      raw.forEach((key, value) => checkMap[key] = value);
      final check = IntegrityCheck.fromMap(checkMap);
      final expectedId = _reportCheckIds.elementAt(index);
      if (check.id != expectedId) {
        throw FormatException('Invalid or duplicate check ID: ${check.id}');
      }
      checks.add(check);
    }
    if (challenge == null
        ? map.containsKey('challenge')
        : map['challenge'] != challenge) {
      throw const FormatException('Report challenge does not match');
    }
    final payload = map['payload'];
    if (payload is! String || payload.length > _maxPayloadLength) {
      throw const FormatException('Malformed report payload');
    }
    final payloadSha256 = map['payloadSha256'];
    if (payloadSha256 is! String || !_payloadHash.hasMatch(payloadSha256)) {
      throw const FormatException('Malformed report payload hash');
    }
    return IntegrityReport._validated(
      observedAt: observedAt,
      signals: signals,
      checks: checks,
      challenge: challenge,
      payload: payload,
      payloadSha256: payloadSha256,
    );
  }
}

Map<String, Object> _jsonMap(Map raw, int depth) {
  final normalized = _validateJson(raw, depth);
  if (normalized is! Map<String, Object>) {
    throw const FormatException('Evidence must be an object');
  }
  return normalized;
}

Object? _validateJson(Object? value, int depth) {
  if (depth > 8) {
    throw const FormatException('Evidence nesting is too deep');
  }
  if (value == null || value is bool || value is String || value is num) {
    return value;
  }
  if (value is List) {
    if (value.length > 256) {
      throw const FormatException('Evidence list is too large');
    }
    return List<Object?>.unmodifiable(
      value.map((item) => _validateJson(item, depth + 1)),
    );
  }
  if (value is Map) {
    if (value.length > 64) {
      throw const FormatException('Evidence object is too large');
    }
    final result = <String, Object>{};
    for (final entry in value.entries) {
      if (entry.key is! String || (entry.key as String).length > 128) {
        throw const FormatException('Invalid evidence key');
      }
      final child = _validateJson(entry.value, depth + 1);
      if (child == null) {
        throw const FormatException('Evidence values cannot be null');
      }
      result[entry.key as String] = child;
    }
    return Map<String, Object>.unmodifiable(result);
  }
  throw const FormatException('Evidence is not JSON-compatible');
}
