import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mobile_hardening_kit/mobile_hardening_kit.dart';
import 'package:mobile_hardening_kit_example/owned_lab_collector.dart';

class _QueuedCallbackStream extends Stream<HardeningSignal> {
  _QueuedCallbackStream(this.source);

  final Stream<HardeningSignal> source;
  void Function(HardeningSignal)? _onData;

  @override
  StreamSubscription<HardeningSignal> listen(
    void Function(HardeningSignal)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) {
    _onData = onData;
    return source.listen(
      onData,
      onError: onError,
      onDone: onDone,
      cancelOnError: cancelOnError,
    );
  }

  // Model a native callback already queued when cancellation began.
  void deliverQueued(HardeningSignal signal) => _onData!(signal);
}

class _ControlledKit extends MobileHardeningKit {
  _ControlledKit({this.onScreenCancel, this.onIntegrityCancel});

  final Future<void> Function()? onScreenCancel;
  final Future<void> Function()? onIntegrityCancel;
  final List<StreamController<HardeningSignal>> screens =
      <StreamController<HardeningSignal>>[];
  final List<StreamController<HardeningSignal>> integrities =
      <StreamController<HardeningSignal>>[];
  late _QueuedCallbackStream screenStream;

  StreamController<HardeningSignal> get screen => screens.last;
  StreamController<HardeningSignal> get integrity => integrities.last;

  @override
  Stream<HardeningSignal> get screenEvents {
    final controller = StreamController<HardeningSignal>(
      sync: true,
      onCancel: onScreenCancel,
    );
    screens.add(controller);
    screenStream = _QueuedCallbackStream(controller.stream);
    return screenStream;
  }

  @override
  Stream<HardeningSignal> integrityEvents([
    IntegrityMonitorConfig config = const IntegrityMonitorConfig(),
  ]) {
    final controller = StreamController<HardeningSignal>(
      sync: true,
      onCancel: onIntegrityCancel,
    );
    integrities.add(controller);
    return controller.stream;
  }

  Future<void> close() async {
    await Future.wait(<Future<void>>[
      for (final controller in screens) controller.close(),
      for (final controller in integrities) controller.close(),
    ]);
  }
}

/// Real `report` channel call with inert event streams.
class _ReportKit extends _ControlledKit {
  @override
  Future<IntegrityReport> report({
    IntegrityBaseline baseline = const IntegrityBaseline(),
    String? challenge,
  }) => MobileHardeningKit().report(baseline: baseline, challenge: challenge);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('test/bulwark_lab');
  const kitChannel = MethodChannel('mobile_hardening_kit');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final writes = <String>[];
  var snapshotCalls = 0;

  setUp(() {
    writes.clear();
    snapshotCalls = 0;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'appendEvidence') writes.add(call.arguments as String);
      return null;
    });
    messenger.setMockMethodCallHandler(kitChannel, (call) async {
      if (call.method == 'snapshot') {
        snapshotCalls++;
        return <Object?>[];
      }
      fail('Unexpected kit method ${call.method}');
    });
  });

  tearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
    messenger.setMockMethodCallHandler(kitChannel, null);
  });

  test('validates command schema, nonce, digest, command and size', () {
    Map<String, Object?> command(String action) => <String, Object?>{
      'schema': 'bulwark/lab-command@1',
      'session_id': 'a' * 32,
      'artifact_sha256': 'b' * 64,
      'command': action,
    };

    expect(
      OwnedLabCollector.decodeCommand(
        jsonEncode(command('snapshot')),
      )['command'],
      'snapshot',
    );
    expect(
      () => OwnedLabCollector.decodeCommand(jsonEncode(command('unknown'))),
      throwsFormatException,
    );
    final invalidNonce = command('report')..['session_id'] = 'bad';
    expect(
      () => OwnedLabCollector.decodeCommand(jsonEncode(invalidNonce)),
      throwsFormatException,
    );
    final invalidDigest = command('report')..['artifact_sha256'] = '0';
    expect(
      () => OwnedLabCollector.decodeCommand(jsonEncode(invalidDigest)),
      throwsFormatException,
    );
    expect(
      () => OwnedLabCollector.decodeCommand('x' * (192 * 1024 + 1)),
      throwsFormatException,
    );
  });

  test(
    'ready handshake then snapshot writes actual bounded evidence',
    () async {
      final collector = OwnedLabCollector(channel: channel);
      await collector.attach();
      final command = jsonEncode(<String, Object?>{
        'schema': 'bulwark/lab-command@1',
        'session_id': 'a' * 32,
        'artifact_sha256': 'b' * 64,
        'command': 'snapshot',
      });
      // Invoke the registered Dart handler using the test platform channel.
      await messenger.handlePlatformMessage(
        channel.name,
        const StandardMethodCodec().encodeMethodCall(
          MethodCall('command', command),
        ),
        (_) {},
      );
      expect(writes, hasLength(2));
      final control = jsonDecode(writes.first) as Map<String, Object?>;
      final evidence = jsonDecode(writes.last) as Map<String, Object?>;
      expect(control['schema'], 'bulwark/lab-control@1');
      expect(evidence['schema'], 'bulwark/lab-evidence@1');
      expect(evidence['action'], 'snapshot');
      expect(evidence['source'], 'actual_kit_snapshot');
      expect(evidence['signals'], isEmpty);
      expect(evidence['checks'], isEmpty);
      expect(snapshotCalls, 1);
      await collector.dispose();
    },
  );

  test('report forwards the team baseline and every check', () async {
    Object? sentBaseline;
    const ids = <String>[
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
    ];
    messenger.setMockMethodCallHandler(kitChannel, (call) async {
      sentBaseline = (call.arguments as Map)['baseline'];
      return <String, Object?>{
        'schema': 'mhk/integrity-report@1',
        'observedAt': '2026-01-02T00:00:00.000Z',
        'signals': <Object?>[],
        'checks': <Object?>[
          for (final id in ids)
            <String, Object?>{
              'id': id,
              'outcome': 'unsupported',
              'reason': 'platform',
              'evidence': <String, Object?>{},
            },
        ],
        'challenge': (call.arguments as Map)['challenge'],
        'payload': '{}',
        'payloadSha256': 'A' * 43,
      };
    });
    final kit = _ReportKit();
    final collector = OwnedLabCollector(channel: channel, kit: kit);
    await collector.attach();
    Future<void> report(Object? teams) => messenger.handlePlatformMessage(
      channel.name,
      const StandardMethodCodec().encodeMethodCall(
        MethodCall(
          'command',
          jsonEncode(<String, Object?>{
            'schema': 'bulwark/lab-command@1',
            'session_id': 'a' * 32,
            'artifact_sha256': 'b' * 64,
            'command': 'report',
            'baseline': <String, Object?>{'iosTeamIdentifiers': teams},
          }),
        ),
      ),
      (_) {},
    );

    await report(<String>['AAAAAAAAAA']);
    expect((sentBaseline! as Map)['iosTeamIdentifiers'], <String>[
      'AAAAAAAAAA',
    ]);
    final evidence = writes
        .map((row) => jsonDecode(row) as Map<String, Object?>)
        .singleWhere((row) => row['schema'] == 'bulwark/lab-evidence@1');
    expect((evidence['checks']! as List).map((c) => (c as Map)['id']), ids);

    sentBaseline = null;
    await report('AAAAAAAAAA');
    expect(sentBaseline, isNull);
    await collector.dispose();
    await kit.close();
  });

  Map<String, Object?> binding(String payload, Object? challenge) {
    return <String, Object?>{
      'schema': 'mhk/integrity-report@1',
      'observedAt': '2026-01-02T00:00:00.000Z',
      'signals': <Object?>[],
      'checks': <Object?>[
        for (final id in <String>[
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
        ])
          <String, Object?>{
            'id': id,
            'outcome': 'unsupported',
            'reason': 'platform',
            'evidence': <String, Object?>{},
          },
      ],
      'challenge': challenge,
      'payload': payload,
      'payloadSha256': 'B' * 43,
    };
  }

  Future<void> command(String name) => messenger.handlePlatformMessage(
    channel.name,
    const StandardMethodCodec().encodeMethodCall(
      MethodCall(
        'command',
        jsonEncode(<String, Object?>{
          'schema': 'bulwark/lab-command@1',
          'session_id': 'a' * 32,
          'artifact_sha256': 'b' * 64,
          'command': name,
        }),
      ),
    ),
    (_) {},
  );

  List<Map<String, Object?>> evidenceRows() => writes
      .map((row) => jsonDecode(row) as Map<String, Object?>)
      .where((row) => row['schema'] == 'bulwark/lab-evidence@1')
      .toList();

  test('report rows carry the binding and pass the payload through', () async {
    // Spacing, escapes, number forms and non-ASCII text that any re-encoding
    // of the payload would change.
    const payload =
        '{ "z":1.0, "a":1e3,"s":"\\u0041 \\/ \\" é 😀 \u2028","n":null }';
    final challenges = <Object?>[];
    messenger.setMockMethodCallHandler(kitChannel, (call) async {
      if (call.method == 'snapshot') return <Object?>[];
      final challenge = (call.arguments as Map)['challenge'];
      challenges.add(challenge);
      return binding(payload, challenge);
    });
    final kit = _ReportKit();
    final collector = OwnedLabCollector(channel: channel, kit: kit);
    await collector.attach();
    await command('report');
    await command('report');
    await command('snapshot');

    final rows = evidenceRows();
    expect(rows, hasLength(3));
    for (var i = 0; i < 2; i++) {
      expect(rows[i]['payload'], payload);
      expect(rows[i]['payloadSha256'], 'B' * 43);
      expect(rows[i]['challenge'], challenges[i]);
      expect(challenges[i], matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
    }
    expect(challenges[0], isNot(challenges[1]));
    expect(rows[2].keys, isNot(contains('challenge')));
    expect(rows[2].keys, isNot(contains('payload')));
    expect(rows[2].keys, isNot(contains('payloadSha256')));
    await collector.dispose();
    await kit.close();
  });

  test('an oversized report row is refused, never truncated', () async {
    messenger.setMockMethodCallHandler(kitChannel, (call) async {
      return binding('"' * 140000, (call.arguments as Map)['challenge']);
    });
    final kit = _ReportKit();
    final collector = OwnedLabCollector(channel: channel, kit: kit);
    await collector.attach();
    await command('report');

    expect(evidenceRows(), isEmpty);
    final last = jsonDecode(writes.last) as Map<String, Object?>;
    expect(last['phase'], 'error');
    await collector.dispose();
    await kit.close();
  });

  test('rejects replacement of the active artifact-bound session', () async {
    final collector = OwnedLabCollector(channel: channel);
    await collector.attach();
    Future<void> send(String session, String artifact) async {
      await messenger.handlePlatformMessage(
        channel.name,
        const StandardMethodCodec().encodeMethodCall(
          MethodCall(
            'command',
            jsonEncode(<String, Object?>{
              'schema': 'bulwark/lab-command@1',
              'session_id': session,
              'artifact_sha256': artifact,
              'command': 'snapshot',
            }),
          ),
        ),
        (_) {},
      );
    }

    await send('a' * 32, 'b' * 64);
    await send('c' * 32, 'd' * 64);
    expect(snapshotCalls, 1);
    expect(writes, hasLength(3));
    final observation = jsonDecode(writes[1]) as Map<String, Object?>;
    final rejection = jsonDecode(writes[2]) as Map<String, Object?>;
    expect(observation['session_id'], 'a' * 32);
    expect(observation['artifact_sha256'], 'b' * 64);
    expect(observation['source'], 'actual_kit_snapshot');
    expect(rejection['schema'], 'bulwark/lab-control@1');
    expect(rejection['phase'], 'error');
    expect(rejection['session_id'], 'a' * 32);
    expect((rejection['error'] as Map)['kind'], 'session_mismatch');
  });

  Future<void> send(
    String action, {
    String session = 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
    String artifact =
        'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  }) async {
    await messenger.handlePlatformMessage(
      channel.name,
      const StandardMethodCodec().encodeMethodCall(
        MethodCall(
          'command',
          jsonEncode(<String, Object?>{
            'schema': 'bulwark/lab-command@1',
            'session_id': session,
            'artifact_sha256': artifact,
            'command': action,
          }),
        ),
      ),
      (_) {},
    );
  }

  test(
    'failed cancellation still cancels both observers before returning',
    () async {
      var screenCancels = 0;
      var integrityCancels = 0;
      final integrityGate = Completer<void>();
      final kit = _ControlledKit(
        onScreenCancel: () {
          screenCancels++;
          throw StateError('screen cancel failed');
        },
        onIntegrityCancel: () {
          integrityCancels++;
          return integrityGate.future;
        },
      );
      final collector = OwnedLabCollector(channel: channel, kit: kit);
      await collector.attach();
      await send('startMonitoring');
      var disposalFinished = false;
      final disposal = collector.dispose().whenComplete(() {
        disposalFinished = true;
      });
      await Future<void>(() {});
      expect(screenCancels, 1);
      expect(integrityCancels, 1);
      expect(disposalFinished, isFalse);
      integrityGate.complete();
      Object? cancellationFailure;
      try {
        await disposal;
      } catch (error) {
        cancellationFailure = error;
      }
      expect(cancellationFailure, isA<ParallelWaitError>());
      final nestedErrors =
          (cancellationFailure! as ParallelWaitError).errors as List<Object?>;
      expect(
        nestedErrors.whereType<AsyncError>().map((error) => error.error),
        contains(isA<StateError>()),
      );
      await kit.close();
    },
  );

  test('replacement start waits for prior observer cancellation', () async {
    final gate = Completer<void>();
    final kit = _ControlledKit(onScreenCancel: () => gate.future);
    final collector = OwnedLabCollector(channel: channel, kit: kit);
    await collector.attach();
    await send('startMonitoring');
    final stop = send('stopMonitoring');
    final replacement = send('startMonitoring');
    await Future<void>(() {});
    expect(
      writes
          .map((row) => jsonDecode(row) as Map<String, Object?>)
          .where((row) => row['phase'] == 'monitoring_started'),
      hasLength(1),
    );
    gate.complete();
    await Future.wait(<Future<void>>[stop, replacement]);
    expect(
      writes
          .map((row) => jsonDecode(row) as Map<String, Object?>)
          .where((row) => row['phase'] == 'monitoring_started'),
      hasLength(2),
    );
    await collector.dispose();
    await kit.close();
  });

  test(
    'completion of an older stop leaves replacement monitoring active',
    () async {
      final gate = Completer<void>();
      final kit = _ControlledKit(onScreenCancel: () => gate.future);
      final evidenceWritten = Completer<void>();
      final collector = OwnedLabCollector(
        channel: channel,
        kit: kit,
        onEvidence: (_) => evidenceWritten.complete(),
      );
      await collector.attach();
      await send('startMonitoring');
      final oldStop = send('stopMonitoring');
      final replacement = send('startMonitoring');
      gate.complete();
      await Future.wait(<Future<void>>[oldStop, replacement]);

      kit.screen.add(
        HardeningSignal(
          type: HardeningSignalType.screenCaptureActive,
          observedAt: DateTime.utc(2026, 1, 2),
          metadata: const <String, Object>{'active': true},
        ),
      );
      await evidenceWritten.future;
      final evidence = writes
          .map((row) => jsonDecode(row) as Map<String, Object?>)
          .where((row) => row['schema'] == 'bulwark/lab-evidence@1');
      expect(evidence, hasLength(1));
      expect(evidence.single['action'], 'screenEvents');
      await collector.dispose();
      await kit.close();
    },
  );

  test(
    'disposed session callback cannot append into a replacement session',
    () async {
      final oldKit = _ControlledKit();
      final oldCollector = OwnedLabCollector(channel: channel, kit: oldKit);
      await oldCollector.attach();
      await send('startMonitoring');
      await oldCollector.dispose();

      final newKit = _ControlledKit();
      final evidenceWritten = Completer<void>();
      final newCollector = OwnedLabCollector(
        channel: channel,
        kit: newKit,
        onEvidence: (_) => evidenceWritten.complete(),
      );
      await newCollector.attach();
      await send('startMonitoring', session: 'a' * 32, artifact: 'b' * 64);
      oldKit.screenStream.deliverQueued(
        HardeningSignal(
          type: HardeningSignalType.screenCaptureActive,
          observedAt: DateTime.utc(2026, 1, 2),
        ),
      );
      await Future<void>(() {});
      expect(
        writes.map((row) => jsonDecode(row)['schema']),
        isNot(contains('bulwark/lab-evidence@1')),
      );
      newKit.integrity.add(
        HardeningSignal(
          type: HardeningSignalType.instrumentation,
          observedAt: DateTime.utc(2026, 1, 2),
        ),
      );
      await evidenceWritten.future;
      final evidence = writes
          .map((row) => jsonDecode(row) as Map<String, Object?>)
          .where((row) => row['schema'] == 'bulwark/lab-evidence@1')
          .toList();
      expect(evidence, hasLength(1));
      expect(evidence.single['session_id'], 'a' * 32);
      expect(evidence.single['artifact_sha256'], 'b' * 64);
      expect(evidence.single['action'], 'integrityEvents');
      await oldKit.close();
      await newKit.close();
    },
  );
}
