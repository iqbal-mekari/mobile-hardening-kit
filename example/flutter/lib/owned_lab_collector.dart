import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:flutter/services.dart';
import 'package:mobile_hardening_kit/mobile_hardening_kit.dart';

const ownedLabChannel = MethodChannel('mhk/bulwark_lab');
const _maxCommandBytes = 192 * 1024;
const _maxEvidenceBytes = 256 * 1024;
const _nonce = r'^[0-9a-f]{32}$';
const _sha256 = r'^[0-9a-f]{64}$';

class OwnedLabCollector {
  OwnedLabCollector({
    MobileHardeningKit? kit,
    MethodChannel? channel,
    this.onStatus,
    this.onEvidence,
    this.onExportPath,
  }) : _providedKit = kit,
       _channel = channel ?? ownedLabChannel;

  final void Function(String status)? onStatus;
  final void Function(Map<String, Object?> evidence)? onEvidence;
  final void Function(String path)? onExportPath;
  final MobileHardeningKit? _providedKit;
  late final MobileHardeningKit _kit;
  final MethodChannel _channel;
  final Map<String, Object?> _activeSession = <String, Object?>{};
  StreamSubscription<HardeningSignal>? _events;
  StreamSubscription<HardeningSignal>? _screenEvents;
  int _monitoringGeneration = 0;
  Timer? _monitoringTimer;
  Future<void>? _monitoringCancellation;
  bool _disposed = false;
  int _sequence = 0;
  Future<void> _appendTail = Future<void>.value();

  Future<void> attach() async {
    if (_disposed) throw StateError('Collector is disposed');
    _channel.setMethodCallHandler(_handleCall);
    await _channel.invokeMethod<void>('ready');
  }

  Future<Object?> _handleCall(MethodCall call) async {
    if (call.method != 'command' || call.arguments is! String) {
      throw PlatformException(code: 'invalid_command');
    }
    final command = decodeCommand(call.arguments as String);
    final sessionId = command['session_id']! as String;
    if (_activeSession.isEmpty) {
      final expectedSignature = command['expected_signature_sha256'] as String?;
      final trustedPackages =
          (command['trusted_accessibility_packages'] as List<Object?>? ??
                  const <Object?>[])
              .cast<String>()
              .toSet();
      _kit =
          _providedKit ??
          MobileHardeningKit(
            expectedSigningCertificateSha256: expectedSignature,
            trustedAccessibilityPackages: trustedPackages,
          );
      _activeSession.addAll(command);
    } else if (_activeSession['session_id'] != sessionId ||
        _activeSession['artifact_sha256'] != command['artifact_sha256'] ||
        (command.containsKey('expected_signature_sha256') &&
            _activeSession['expected_signature_sha256'] !=
                command['expected_signature_sha256']) ||
        (command.containsKey('trusted_accessibility_packages') &&
            (_activeSession['trusted_accessibility_packages'] as List?)?.join(
                  '\n',
                ) !=
                (command['trusted_accessibility_packages'] as List).join(
                  '\n',
                ))) {
      await _writeControl(
        'error',
        error: <String, String>{
          'kind': 'session_mismatch',
          'message': 'Command does not match the active lab session.',
        },
      );
      throw PlatformException(
        code: 'session_mismatch',
        message: 'Command does not match the active lab session.',
      );
    }
    final action = command['command']! as String;
    onStatus?.call('Accepted $action for session $sessionId');
    try {
      await _writeControl('accepted');
      switch (action) {
        case 'snapshot':
          final signals = await _kit.snapshot();
          await _writeEvidence(
            'snapshot',
            'actual_kit_snapshot',
            signals,
            const <Map<String, Object?>>[],
          );
          break;
        case 'report':
          await _writeReport(command);
          break;
        case 'startMonitoring':
          final sessionId = _activeSession['session_id'];
          final artifactHash = _activeSession['artifact_sha256'];
          final stopping = _stopMonitoring();
          final generation = _monitoringGeneration;
          await stopping;
          if (!_isCurrentMonitoring(generation, sessionId, artifactHash)) break;
          _events = _kit.integrityEvents().listen(
            (signal) {
              if (_isCurrentMonitoring(generation, sessionId, artifactHash)) {
                unawaited(_writeEvent(signal));
              }
            },
            onError: (Object error, StackTrace stack) {
              unawaited(
                _monitoringError(generation, sessionId, artifactHash, error),
              );
            },
          );
          _screenEvents = _kit.screenEvents.listen(
            (signal) {
              if (_isCurrentMonitoring(generation, sessionId, artifactHash)) {
                unawaited(_writeScreenEvent(signal));
              }
            },
            onError: (Object error, StackTrace stack) {
              unawaited(
                _monitoringError(generation, sessionId, artifactHash, error),
              );
            },
          );
          await _writeControl('monitoring_started');
          if (!_isCurrentMonitoring(generation, sessionId, artifactHash)) break;
          _monitoringTimer = Timer(const Duration(seconds: 15), () {
            if (_isCurrentMonitoring(generation, sessionId, artifactHash)) {
              unawaited(_stopMonitoring(writeControl: true));
            }
          });
          break;
        case 'stopMonitoring':
          await _stopMonitoring();
          await _writeControl('monitoring_stopped');
          break;
        case 'finish':
          try {
            await _stopMonitoring();
            await _writeControl('finished');
          } finally {
            _channel.setMethodCallHandler(null);
          }
          break;
      }
    } catch (error) {
      try {
        await _stopMonitoring();
      } finally {
        await _writeControl('error', error: _safeError(error));
      }
      rethrow;
    }
    return null;
  }

  Future<void> _writeReport(Map<String, Object?> command) async {
    StreamSubscription<HardeningSignal>? screenEvents;
    StreamSubscription<HardeningSignal>? integrityEvents;
    late final IntegrityReport report;
    late final Map<String, Object?> performance;
    try {
      screenEvents = _kit.screenEvents.listen((_) {});
      integrityEvents = _kit.integrityEvents().listen((_) {});
      final stopwatch = Stopwatch()..start();
      var heartbeatCount = 0;
      var maxHeartbeatGapUs = 0;
      var previousHeartbeatUs = 0;
      final timer = Timer.periodic(const Duration(milliseconds: 16), (_) {
        final elapsedUs = stopwatch.elapsedMicroseconds;
        heartbeatCount++;
        final gapUs = elapsedUs - previousHeartbeatUs;
        if (gapUs > maxHeartbeatGapUs) {
          maxHeartbeatGapUs = gapUs;
        }
        previousHeartbeatUs = elapsedUs;
      });
      try {
        report = await _kit.report(
          baseline: _decodeBaseline(command['baseline']),
          challenge: _labChallenge(),
        );
      } finally {
        final elapsedUs = stopwatch.elapsedMicroseconds;
        stopwatch.stop();
        timer.cancel();
        final trailingGapUs = elapsedUs - previousHeartbeatUs;
        if (trailingGapUs > maxHeartbeatGapUs) {
          maxHeartbeatGapUs = trailingGapUs;
        }
        performance = <String, Object?>{
          'consumer_elapsed_us': elapsedUs,
          'ui_heartbeat_count': heartbeatCount,
          'max_ui_heartbeat_gap_us': maxHeartbeatGapUs,
          'heartbeat_interval_us': 16000,
        };
      }
    } finally {
      await <Future<void>>[
        if (screenEvents != null) Future<void>.sync(screenEvents.cancel),
        if (integrityEvents != null) Future<void>.sync(integrityEvents.cancel),
      ].wait;
    }
    await _writeEvidence(
      'report',
      'actual_kit_report',
      report.signals,
      report.checks.map(_encodeCheck).toList(growable: false),
      performance: performance,
      binding: <String, Object?>{
        'challenge': ?report.challenge,
        'payload': report.payload,
        'payloadSha256': report.payloadSha256,
      },
    );
  }

  /// Only exercises the report binding: no server issued this challenge, so it
  /// gives no replay protection.
  static String _labChallenge() {
    final random = Random.secure();
    return base64Url
        .encode(List<int>.generate(32, (_) => random.nextInt(256)))
        .replaceAll('=', '');
  }

  bool _isCurrentMonitoring(
    int generation,
    Object? sessionId,
    Object? artifactHash,
  ) =>
      !_disposed &&
      generation == _monitoringGeneration &&
      _activeSession['session_id'] == sessionId &&
      _activeSession['artifact_sha256'] == artifactHash;

  Future<void> _monitoringError(
    int generation,
    Object? sessionId,
    Object? artifactHash,
    Object error,
  ) async {
    if (!_isCurrentMonitoring(generation, sessionId, artifactHash)) return;
    try {
      await _stopMonitoring();
    } finally {
      await _writeControl('error', error: _safeError(error));
    }
  }

  Future<void> _stopMonitoring({bool writeControl = false}) async {
    final generation = ++_monitoringGeneration;
    _monitoringTimer?.cancel();
    _monitoringTimer = null;
    final integrityEvents = _events;
    final screenEvents = _screenEvents;
    _events = null;
    _screenEvents = null;
    final previousCancellation = _monitoringCancellation;
    final cancellation = <Future<void>>[
      ?previousCancellation,
      if (integrityEvents != null) Future<void>.sync(integrityEvents.cancel),
      if (screenEvents != null) Future<void>.sync(screenEvents.cancel),
    ].wait;
    _monitoringCancellation = cancellation;
    try {
      await cancellation;
    } finally {
      if (identical(_monitoringCancellation, cancellation)) {
        _monitoringCancellation = null;
      }
    }
    if (writeControl && !_disposed && generation == _monitoringGeneration) {
      await _writeControl('monitoring_stopped');
    }
  }

  static Map<String, Object?> decodeCommand(String encoded) {
    if (utf8.encode(encoded).length > _maxCommandBytes) {
      throw const FormatException('Command exceeds size limit');
    }
    final value = jsonDecode(encoded);
    if (value is! Map<String, dynamic> ||
        value['schema'] != 'bulwark/lab-command@1' ||
        value['session_id'] is! String ||
        !RegExp(_nonce).hasMatch(value['session_id'] as String) ||
        value['artifact_sha256'] is! String ||
        !RegExp(_sha256).hasMatch(value['artifact_sha256'] as String) ||
        !const <String>{
          'snapshot',
          'report',
          'startMonitoring',
          'stopMonitoring',
          'finish',
        }.contains(value['command']) ||
        (value['expected_signature_sha256'] != null &&
            (value['expected_signature_sha256'] is! String ||
                !RegExp(_sha256)
                    .hasMatch(value['expected_signature_sha256'] as String))) ||
        (value['trusted_accessibility_packages'] != null &&
            (value['trusted_accessibility_packages'] is! List ||
                (value['trusted_accessibility_packages'] as List).any(
                  (item) => item is! String || item.length > 255,
                ))) ||
        (value['baseline'] != null && value['baseline'] is! Map)) {
      throw const FormatException('Malformed lab command');
    }
    return value.cast<String, Object?>();
  }

  Future<void> _writeEvent(HardeningSignal signal) => _writeEvidence(
    'integrityEvents',
    'actual_kit_event',
    <HardeningSignal>[signal],
    const [],
  );

  Future<void> _writeScreenEvent(HardeningSignal signal) => _writeEvidence(
    'screenEvents',
    'actual_kit_event',
    <HardeningSignal>[signal],
    const [],
  );

  Future<void> _writeEvidence(
    String action,
    String source,
    List<HardeningSignal> signals,
    List<Map<String, Object?>> checks, {
    Map<String, Object?>? performance,
    Map<String, Object?>? binding,
  }) async {
    final row = _baseRow()
      ..addAll(<String, Object?>{
        'schema': 'bulwark/lab-evidence@1',
        'action': action,
        'source': source,
        'signals': signals.map(_encodeSignal).toList(growable: false),
        'checks': checks,
        'performance': ?performance,
        'observed_at': DateTime.now().toUtc().toIso8601String(),
        'restoration': 'not_required',
        ...?binding,
      });
    await _append(row);
  }

  Future<void> _writeControl(String phase, {Map<String, String>? error}) async {
    final row = _baseRow()
      ..addAll(<String, Object?>{
        'schema': 'bulwark/lab-control@1',
        'observed_at': DateTime.now().toUtc().toIso8601String(),
        'phase': phase,
        'error': ?error,
      });
    await _append(row);
  }

  Map<String, Object?> _baseRow() => <String, Object?>{
    'session_id': _activeSession['session_id'],
    'artifact_sha256': _activeSession['artifact_sha256'],
  };

  static IntegrityBaseline _decodeBaseline(Object? value) {
    if (value == null) return const IntegrityBaseline();
    if (value is! Map<String, dynamic>) {
      throw const FormatException('Malformed integrity baseline');
    }
    final installers = value['androidInstallerPackages'];
    final libraries = value['androidNativeLibraryDigests'];
    final images = value['iosBundledImages'];
    final teams = value['iosTeamIdentifiers'];
    if ((installers != null &&
            (installers is! List ||
                installers.any((item) => item is! String))) ||
        (libraries != null && libraries is! Map) ||
        (images != null &&
            (images is! List || images.any((item) => item is! String))) ||
        (teams != null &&
            (teams is! List || teams.any((item) => item is! String)))) {
      throw const FormatException('Malformed integrity baseline');
    }
    final libraryDigests = <String, String>{};
    if (libraries is Map) {
      for (final entry in libraries.entries) {
        if (entry.key is! String || entry.value is! String) {
          throw const FormatException('Malformed integrity baseline');
        }
        libraryDigests[entry.key as String] = entry.value as String;
      }
    }
    return IntegrityBaseline(
      androidInstallerPackages: (installers as List? ?? const [])
          .cast<String>()
          .toSet(),
      androidNativeLibraryDigests: libraryDigests,
      iosBundledImages: (images as List? ?? const []).cast<String>().toSet(),
      iosTeamIdentifiers: (teams as List? ?? const []).cast<String>().toSet(),
    );
  }

  Future<void> _append(Map<String, Object?> row) {
    final write = _appendTail.then((_) async {
      if (_disposed) return;
      row['sequence'] = _sequence + 1;
      final encoded = jsonEncode(row);
      if (utf8.encode(encoded).length >= _maxEvidenceBytes) {
        throw const FormatException('Evidence exceeds size limit');
      }
      final path = await _channel.invokeMethod<String>(
        'appendEvidence',
        encoded,
      );
      _sequence++;
      if (path != null && path.length <= 1024) onExportPath?.call(path);
      final schema = row['schema'];
      if (schema == 'bulwark/lab-evidence@1') {
        onEvidence?.call(Map<String, Object?>.unmodifiable(row));
      } else if (row['phase'] is String) {
        onStatus?.call('Collector status: ${row['phase']}');
      }
    });
    _appendTail = write.then<void>(
      (_) {},
      onError: (Object error, StackTrace stack) {},
    );
    return write;
  }

  static Map<String, Object?> _encodeSignal(HardeningSignal signal) =>
      <String, Object?>{
        'type': signal.type.name,
        'observedAt': signal.observedAt.toUtc().toIso8601String(),
        'metadata': signal.metadata,
      };

  static Map<String, Object?> _encodeCheck(IntegrityCheck check) =>
      <String, Object?>{
        'id': check.id,
        'outcome': switch (check.outcome) {
          IntegrityCheckOutcome.observed => 'observed',
          IntegrityCheckOutcome.notDetected => 'not_detected',
          IntegrityCheckOutcome.unsupported => 'unsupported',
          IntegrityCheckOutcome.notConfigured => 'not_configured',
          IntegrityCheckOutcome.unavailable => 'unavailable',
          IntegrityCheckOutcome.error => 'error',
        },
        'reason': check.reason,
        'evidence': check.evidence,
      };

  static Map<String, String> _safeError(Object error) {
    final message = error.toString().replaceAll(RegExp(r'[/\\]'), '_');
    return <String, String>{
      'kind': error is PlatformException
          ? error.code
          : error.runtimeType.toString(),
      'message': message.substring(
        0,
        message.length < 256 ? message.length : 256,
      ),
    };
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    _channel.setMethodCallHandler(null);
    await _stopMonitoring();
  }
}
