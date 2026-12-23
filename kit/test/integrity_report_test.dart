import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mobile_hardening_kit/mobile_hardening_kit.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('mobile_hardening_kit');
  const screenEvents = EventChannel('mobile_hardening_kit/events');
  const integrityEvents = EventChannel('mobile_hardening_kit/integrity_events');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
    messenger.setMockStreamHandler(screenEvents, null);
    messenger.setMockStreamHandler(integrityEvents, null);
  });

  Map<Object?, Object?> reportMap(String outcome) => <Object?, Object?>{
    'schema': 'mhk/integrity-report@1',
    'observedAt': '2026-11-06T00:00:00.000Z',
    'signals': <Object?>[],
    'checks': <Object?>[
      <Object?, Object?>{
        'id': 'android.signer.matches_expected',
        'outcome': outcome,
        'reason': 'expected_signer_absent',
        'evidence': <Object?, Object?>{},
      },
      <Object?, Object?>{
        'id': 'android.install_source.matches_expected',
        'outcome': 'unavailable',
        'reason': 'installer_not_attributed',
        'evidence': <Object?, Object?>{},
      },
      <Object?, Object?>{
        'id': 'android.native_libraries.match_expected',
        'outcome': 'not_configured',
        'reason': 'library_baseline_absent',
        'evidence': <Object?, Object?>{},
      },
      <Object?, Object?>{
        'id': 'ios.bundled_images.match_expected',
        'outcome': 'unsupported',
        'reason': 'platform',
        'evidence': <Object?, Object?>{},
      },
      <Object?, Object?>{
        'id': 'android.debuggable',
        'outcome': 'unsupported',
        'reason': 'platform',
        'evidence': <Object?, Object?>{},
      },
      <Object?, Object?>{
        'id': 'android.app.virtual_host',
        'outcome': 'unsupported',
        'reason': 'platform',
        'evidence': <Object?, Object?>{},
      },
      <Object?, Object?>{
        'id': 'android.app.secondary_profile',
        'outcome': 'unsupported',
        'reason': 'platform',
        'evidence': <Object?, Object?>{},
      },
      <Object?, Object?>{
        'id': 'ios.signing_identity.matches_expected',
        'outcome': 'unsupported',
        'reason': 'platform',
        'evidence': <Object?, Object?>{},
      },
      <Object?, Object?>{
        'id': 'android.accessibility.control_risk',
        'outcome': 'unsupported',
        'reason': 'platform',
        'evidence': <Object?, Object?>{},
      },
      <Object?, Object?>{
        'id': 'android.signer.apk_consistent',
        'outcome': 'unsupported',
        'reason': 'platform',
        'evidence': <Object?, Object?>{},
      },
    ],
    'payload': '{}',
    'payloadSha256': 'A' * 43,
  };

  test('decodes explicit outcomes without collapsing unavailable', () {
    for (final (wire, expected) in <(String, IntegrityCheckOutcome)>[
      ('observed', IntegrityCheckOutcome.observed),
      ('not_detected', IntegrityCheckOutcome.notDetected),
      ('unsupported', IntegrityCheckOutcome.unsupported),
      ('not_configured', IntegrityCheckOutcome.notConfigured),
      ('unavailable', IntegrityCheckOutcome.unavailable),
      ('error', IntegrityCheckOutcome.error),
    ]) {
      final report = IntegrityReport.fromMap(reportMap(wire));
      expect(report.checks.first.outcome, expected);
    }
  });

  test('rejects schema, outcome, IDs and malformed check shape', () {
    final wrongSchema = reportMap('observed')
      ..['schema'] = 'mhk/integrity-report@2';
    expect(() => IntegrityReport.fromMap(wrongSchema), throwsFormatException);

    final unknownOutcome = reportMap('clean');
    expect(
      () => IntegrityReport.fromMap(unknownOutcome),
      throwsFormatException,
    );

    final duplicate = reportMap('observed');
    duplicate['checks'] = <Object?>[
      ...(duplicate['checks']! as List<Object?>),
      (duplicate['checks']! as List<Object?>).first,
    ];
    expect(() => IntegrityReport.fromMap(duplicate), throwsFormatException);

    final unknownSignal = reportMap('observed')
      ..['signals'] = <Object?>[
        <Object?, Object?>{
          'type': 'invented',
          'observedAt': '2026-11-06T00:00:00.000Z',
        },
      ];
    expect(() => IntegrityReport.fromMap(unknownSignal), throwsFormatException);
  });

  test('requires UTC timestamp and bounded JSON evidence', () {
    final nonUtc = reportMap('observed')
      ..['observedAt'] = '2026-11-06T00:00:00+01:00';
    expect(() => IntegrityReport.fromMap(nonUtc), throwsFormatException);

    final badEvidence = reportMap('observed');
    (badEvidence['checks']! as List<Object?>).first = <Object?, Object?>{
      'id': 'android.signer.matches_expected',
      'outcome': 'observed',
      'reason': 'bad_evidence',
      'evidence': <Object?, Object?>{'value': Object()},
    };
    expect(() => IntegrityReport.fromMap(badEvidence), throwsFormatException);
  });

  test(
    'baseline serializes a sorted validated snapshot without mutating inputs',
    () {
      final installers = <String>{'com.example.store'};
      final libraries = <String, String>{
        'lib/arm64-v8a/libapp.so': '${'A' * 32}:${'A' * 32}',
      };
      final images = <String>{'Frameworks/App.framework/App'};
      final baseline = IntegrityBaseline(
        androidInstallerPackages: installers,
        androidNativeLibraryDigests: libraries,
        iosBundledImages: images,
      );
      final serialized = baseline.toMap();
      installers.add('com.example.later');
      libraries.clear();
      images.clear();

      expect(serialized['androidInstallerPackages'], <String>[
        'com.example.store',
      ]);
      expect(
        (serialized['androidNativeLibraryDigests']!
            as Map<String, String>)['lib/arm64-v8a/libapp.so'],
        'a' * 64,
      );
      expect(serialized['iosBundledImages'], <String>[
        'Frameworks/App.framework/App',
      ]);
      expect(
        () =>
            (serialized['androidInstallerPackages']! as List<String>).add('x'),
        throwsUnsupportedError,
      );
      expect(
        () =>
            (serialized['androidNativeLibraryDigests']! as Map<String, String>)
                .clear(),
        throwsUnsupportedError,
      );
    },
  );

  test('rejects malformed baselines at serialization boundary', () {
    expect(
      () => const IntegrityBaseline(
        androidInstallerPackages: <String>{'not a package'},
      ).toMap(),
      throwsFormatException,
    );
    expect(
      () => const IntegrityBaseline(
        androidNativeLibraryDigests: <String, String>{
          'lib/arm64-v8a/libapp.so': 'not-a-sha256',
        },
      ).toMap(),
      throwsFormatException,
    );
    expect(
      () => const IntegrityBaseline(
        iosBundledImages: <String>{'Frameworks/../escape'},
      ).toMap(),
      throwsFormatException,
    );
  });
  test(
    'report call transports per-call baseline and does not replace streams',
    () async {
      final calls = <MethodCall>[];
      var screenListenCount = 0;
      var integrityListenCount = 0;
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return reportMap('not_detected');
      });
      messenger.setMockStreamHandler(
        screenEvents,
        MockStreamHandler.inline(
          onListen: (_, _) => screenListenCount++,
          onCancel: (_) {},
        ),
      );
      messenger.setMockStreamHandler(
        integrityEvents,
        MockStreamHandler.inline(
          onListen: (_, _) => integrityListenCount++,
          onCancel: (_) {},
        ),
      );

      final kit = MobileHardeningKit();
      final screenSubscription = kit.screenEvents.listen((_) {});
      final integritySubscription = kit.integrityEvents().listen((_) {});
      await Future<void>.delayed(Duration.zero);
      final result = await kit.report(
        baseline: IntegrityBaseline(
          androidInstallerPackages: <String>{'com.example.store'},
        ),
      );

      expect(result.checks.first.outcome, IntegrityCheckOutcome.notDetected);
      expect(calls.single.method, 'report');
      final arguments = calls.single.arguments! as Map<Object?, Object?>;
      expect(arguments['baseline'], <String, Object?>{
        'androidInstallerPackages': <String>['com.example.store'],
        'androidNativeLibraryDigests': <String, String>{},
        'iosBundledImages': <String>[],
        'iosTeamIdentifiers': <String>[],
      });
      expect(screenListenCount, 1);
      expect(integrityListenCount, 1);
      await screenSubscription.cancel();
      await integritySubscription.cancel();
    },
  );

  test(
    'propagates transport failures instead of producing empty reports',
    () async {
      messenger.setMockMethodCallHandler(channel, (_) async {
        throw PlatformException(code: 'report_busy');
      });
      await expectLater(
        MobileHardeningKit().report(),
        throwsA(isA<PlatformException>()),
      );
    },
  );

  Map<Object?, Object?> signalMap({
    String type = 'root',
    Object? observedAt = '2026-11-06T00:00:00.000Z',
    Object? metadata = const <String, Object>{},
  }) => <Object?, Object?>{
    'type': type,
    'observedAt': observedAt,
    'metadata': metadata,
  };

  Map<Object?, Object?> checkMap(Object? evidence) => <Object?, Object?>{
    'id': 'android.signer.matches_expected',
    'outcome': 'observed',
    'reason': 'signer_observed',
    'evidence': evidence,
  };

  test('decodes all signal types and freezes nested metadata and evidence', () {
    final items = <Object?>[
      'signer',
      3,
      true,
      null,
      <String, Object>{'sha256': 'a' * 64},
    ];
    final metadata = <String, Object>{'items': items};
    final evidence = <String, Object?>{'items': items};
    final raw = reportMap('observed');
    final rawSignals = <Object?>[
      for (final type in HardeningSignalType.values)
        signalMap(type: type.name, metadata: metadata),
    ];
    final rawChecks = raw['checks']! as List<Object?>;
    rawChecks[0] = checkMap(evidence);
    raw['signals'] = rawSignals;

    final report = IntegrityReport.fromMap(raw);
    items.clear();
    metadata.clear();
    evidence.clear();
    rawSignals.clear();
    rawChecks.clear();

    expect(report.observedAt, DateTime.utc(2026, 11, 6));
    expect(
      report.signals.map((signal) => signal.type),
      HardeningSignalType.values,
    );
    expect(report.signals.first.observedAt, DateTime.utc(2026, 11, 6));
    final expected = <Object?>[
      'signer',
      3,
      true,
      null,
      <String, Object>{'sha256': 'a' * 64},
    ];
    expect(report.signals.first.metadata['items'], expected);
    expect(report.checks.first.evidence['items'], expected);
    expect(report.checks, hasLength(10));
    expect(() => report.signals.clear(), throwsUnsupportedError);
    expect(() => report.checks.clear(), throwsUnsupportedError);
    expect(() => report.signals.first.metadata.clear(), throwsUnsupportedError);
    expect(() => report.checks.first.evidence.clear(), throwsUnsupportedError);
    for (final frozen in <List<Object?>>[
      report.signals.first.metadata['items']! as List<Object?>,
      report.checks.first.evidence['items']! as List<Object?>,
    ]) {
      expect(() => frozen.clear(), throwsUnsupportedError);
      expect(
        () => (frozen.last! as Map<String, Object>).clear(),
        throwsUnsupportedError,
      );
    }
  });

  test('public constructors take defensive report and evidence snapshots', () {
    final nested = <Object?>[
      <String, Object>{'matched': true},
    ];
    final metadata = <String, Object>{'nested': nested};
    final evidence = <String, Object?>{'nested': nested};
    final check = IntegrityCheck(
      id: 'android.signer.matches_expected',
      outcome: IntegrityCheckOutcome.observed,
      reason: 'matched',
      evidence: evidence,
    );
    final signals = <HardeningSignal>[
      HardeningSignal(
        type: HardeningSignalType.root,
        observedAt: DateTime.utc(2026, 11, 6),
        metadata: metadata,
      ),
    ];
    final checks = <IntegrityCheck>[check];
    final report = IntegrityReport(
      observedAt: DateTime.utc(2026, 11, 6),
      signals: signals,
      checks: checks,
      payload: '{}',
      payloadSha256: 'A' * 43,
    );
    (nested.single! as Map<String, Object>)['matched'] = false;
    nested.clear();
    metadata.clear();
    evidence.clear();
    signals.clear();
    checks.clear();

    final expected = <Object?>[
      <String, Object>{'matched': true},
    ];
    expect(check.evidence['nested'], expected);
    expect(report.checks.single, same(check));
    expect(report.signals.single.metadata['nested'], expected);
    expect(
      () => report.signals.add(report.signals.single),
      throwsUnsupportedError,
    );
    expect(() => report.checks.clear(), throwsUnsupportedError);
    expect(
      () => (check.evidence['nested']! as List<Object?>).clear(),
      throwsUnsupportedError,
    );
    expect(
      () => report.signals.single.metadata.clear(),
      throwsUnsupportedError,
    );
  });

  for (final timestamp in <Object?>[
    null,
    123,
    'not-a-date',
    '2026-11-06T00:00:00',
    '2026-11-06T00:00:00+00:00',
  ]) {
    test('rejects invalid report timestamp $timestamp', () {
      final raw = reportMap('observed')..['observedAt'] = timestamp;
      expect(() => IntegrityReport.fromMap(raw), throwsFormatException);
    });
  }

  for (final (label, signals, checks) in <(String, Object?, Object?)>[
    ('non-list signals', null, reportMap('observed')['checks']),
    ('non-list checks', <Object?>[], 'checks'),
    (
      'too many signals',
      List<Object?>.generate(12, (_) => signalMap()),
      reportMap('observed')['checks'],
    ),
    ('missing checks', <Object?>[], <Object?>[]),
    ('non-map signal', <Object?>['root'], reportMap('observed')['checks']),
    ('non-map check', <Object?>[], List<Object?>.filled(10, null)),
  ]) {
    test('rejects report collections with $label', () {
      final raw = reportMap('observed')
        ..['signals'] = signals
        ..['checks'] = checks;
      expect(() => IntegrityReport.fromMap(raw), throwsFormatException);
    });
  }

  for (final (field, value) in <(String, Object?)>[
    ('id', null),
    ('id', 'android.signer.unknown'),
    ('outcome', null),
    ('reason', 1),
    ('evidence', <Object?>[]),
  ]) {
    test('rejects malformed check $field=$value', () {
      final raw = checkMap(<String, Object>{})..[field] = value;
      expect(() => IntegrityCheck.fromMap(raw), throwsFormatException);
    });
  }

  test('rejects duplicate and out-of-order canonical check IDs', () {
    final duplicate = reportMap('observed');
    final duplicateChecks = duplicate['checks']! as List<Object?>;
    duplicateChecks[1] = duplicateChecks[0];
    expect(() => IntegrityReport.fromMap(duplicate), throwsFormatException);

    final reordered = reportMap('observed');
    final checks = reordered['checks']! as List<Object?>;
    final first = checks[0];
    checks[0] = checks[1];
    checks[1] = first;
    expect(() => IntegrityReport.fromMap(reordered), throwsFormatException);
  });

  for (final timestamp in <Object?>[
    null,
    'invalid',
    '1970-01-01T00:00:00.000Z',
    '2026-11-06T00:00:00',
    '2026-11-06T00:00:00+00:00',
  ]) {
    test('rejects invalid signal timestamp $timestamp', () {
      final raw = reportMap('observed')
        ..['signals'] = <Object?>[signalMap(observedAt: timestamp)];
      expect(() => IntegrityReport.fromMap(raw), throwsFormatException);
    });
  }

  test('rejects duplicate signal types', () {
    final raw = reportMap('observed')
      ..['signals'] = <Object?>[signalMap(), signalMap()];
    expect(() => IntegrityReport.fromMap(raw), throwsFormatException);
  });

  Map<String, Object?> nestedEvidence(int wrappers) {
    Object value = 'leaf';
    for (var index = 0; index < wrappers; index++) {
      value = <String, Object>{'child': value};
    }
    return <String, Object?>{'nested': value};
  }

  for (final (label, evidence) in <(String, Map<String, Object?>)>[
    ('null object value', <String, Object?>{'value': null}),
    (
      'non-string nested key',
      <String, Object?>{
        'nested': <Object?, Object?>{1: true},
      },
    ),
    ('long key', <String, Object?>{'k' * 129: true}),
    (
      'large object',
      <String, Object?>{
        for (var index = 0; index < 65; index++) '$index': index,
      },
    ),
    ('large list', <String, Object?>{'list': List<int>.filled(257, 1)}),
    ('deep object', nestedEvidence(8)),
    ('non-JSON object', <String, Object?>{'value': Object()}),
  ]) {
    test('rejects $label in check evidence and signal metadata', () {
      expect(
        () => IntegrityCheck.fromMap(checkMap(evidence)),
        throwsFormatException,
      );
      final raw = reportMap('observed')
        ..['signals'] = <Object?>[signalMap(metadata: evidence)];
      if (evidence.values.contains(null)) {
        // The signal decoder rejects null metadata before JSON freezing.
        expect(() => IntegrityReport.fromMap(raw), throwsA(isA<TypeError>()));
      } else {
        expect(() => IntegrityReport.fromMap(raw), throwsFormatException);
      }
    });
  }

  test('accepts exact evidence size and depth limits', () {
    final evidence = <String, Object?>{
      for (var index = 0; index < 63; index++) '$index': index,
      'k' * 128: List<Object?>.filled(256, null),
    };
    final check = IntegrityCheck.fromMap(checkMap(evidence));
    expect(check.evidence, hasLength(64));
    expect(check.evidence['k' * 128], hasLength(256));
    final nested = IntegrityCheck.fromMap(checkMap(nestedEvidence(7)));
    Object leaf = nested.evidence['nested']!;
    for (var index = 0; index < 7; index++) {
      leaf = (leaf as Map<String, Object>)['child']!;
    }
    expect(leaf, 'leaf');
  });

  test('baseline accepts exact collection and string limits', () {
    final longPackage = 'a.${'b' * 253}';
    final longImage = 'F' * 512;
    final baseline = IntegrityBaseline(
      androidInstallerPackages: <String>{
        longPackage,
        for (var index = 0; index < 15; index++) 'com.example.store$index',
      },
      androidNativeLibraryDigests: <String, String>{
        for (var index = 0; index < 16; index++)
          'lib/abi$index/libflutter.so': 'f' * 64,
      },
      iosBundledImages: <String>{
        longImage,
        for (var index = 0; index < 255; index++) 'Frameworks/Image$index',
      },
    );
    final serialized = baseline.toMap();
    final installers = serialized['androidInstallerPackages']! as List<String>;
    final images = serialized['iosBundledImages']! as List<String>;
    expect(installers, hasLength(16));
    expect(installers.first, longPackage);
    expect(serialized['androidNativeLibraryDigests'], hasLength(16));
    expect(images, hasLength(256));
    expect(images.first, longImage);
    expect(() => images.clear(), throwsUnsupportedError);
  });

  for (final (label, baseline) in <(String, IntegrityBaseline)>[
    (
      'too many installers',
      IntegrityBaseline(
        androidInstallerPackages: <String>{
          for (var index = 0; index < 17; index++) 'com.example.store$index',
        },
      ),
    ),
    (
      'too many libraries',
      IntegrityBaseline(
        androidNativeLibraryDigests: <String, String>{
          for (var index = 0; index < 17; index++)
            'lib/abi$index/libapp.so': 'a' * 64,
        },
      ),
    ),
    (
      'too many images',
      IntegrityBaseline(
        iosBundledImages: <String>{
          for (var index = 0; index < 257; index++) 'Frameworks/Image$index',
        },
      ),
    ),
    (
      'invalid library path',
      IntegrityBaseline(
        androidNativeLibraryDigests: <String, String>{
          'lib/arm64-v8a/libother.so': 'a' * 64,
        },
      ),
    ),
    (
      'long installer package',
      IntegrityBaseline(androidInstallerPackages: <String>{'a.${'b' * 254}'}),
    ),
    for (final image in <String>[
      '',
      '/Frameworks/App',
      'Frameworks//App',
      'Frameworks/./App',
      'Frameworks/../App',
      'Frameworks/App/',
      'F' * 513,
    ])
      (
        'invalid image $image',
        IntegrityBaseline(iosBundledImages: <String>{image}),
      ),
  ]) {
    test('rejects baseline with $label', () {
      expect(() => baseline.toMap(), throwsFormatException);
    });
  }

  test(
    'report snapshots baseline before the asynchronous transport boundary',
    () async {
      Map<Object?, Object?>? sent;
      messenger.setMockMethodCallHandler(channel, (call) async {
        sent = call.arguments! as Map<Object?, Object?>;
        return reportMap('observed');
      });
      final installers = <String>{'com.example.store'};
      final libraries = <String, String>{'lib/arm64-v8a/libapp.so': 'a' * 64};
      final images = <String>{'Frameworks/App.framework/App'};
      final pending =
          MobileHardeningKit(expectedSigningCertificateSha256: 'b' * 64).report(
            baseline: IntegrityBaseline(
              androidInstallerPackages: installers,
              androidNativeLibraryDigests: libraries,
              iosBundledImages: images,
            ),
          );
      installers.clear();
      libraries.clear();
      images.clear();
      await pending;

      expect(sent!['expectedSigningCertificateSha256'], 'b' * 64);
      expect(sent!['baseline'], <String, Object?>{
        'androidInstallerPackages': <String>['com.example.store'],
        'androidNativeLibraryDigests': <String, String>{
          'lib/arm64-v8a/libapp.so': 'a' * 64,
        },
        'iosBundledImages': <String>['Frameworks/App.framework/App'],
        'iosTeamIdentifiers': <String>[],
      });
    },
  );

  test('invalid baseline never enters native report transport', () async {
    var calls = 0;
    messenger.setMockMethodCallHandler(channel, (_) async {
      calls++;
      return reportMap('observed');
    });
    await expectLater(
      MobileHardeningKit().report(
        baseline: const IntegrityBaseline(iosBundledImages: <String>{'../App'}),
      ),
      throwsFormatException,
    );
    expect(calls, 0);
  });

  test(
    'rejects missing native report rather than returning an empty report',
    () async {
      messenger.setMockMethodCallHandler(channel, (_) async => null);
      await expectLater(MobileHardeningKit().report(), throwsFormatException);
    },
  );

  test('team identifiers are validated, bounded and sorted', () {
    expect(
      const IntegrityBaseline(iosTeamIdentifiers: {'ZZZZZZZZZZ', 'AAAAAAAAA1'})
          .toMap()['iosTeamIdentifiers'],
      <String>['AAAAAAAAA1', 'ZZZZZZZZZZ'],
    );
    for (final teams in <Set<String>>[
      {'short'},
      {'aaaaaaaaaa'},
      {for (var i = 0; i < 9; i++) 'AAAAAAAAA$i'},
    ]) {
      expect(
        () => IntegrityBaseline(iosTeamIdentifiers: teams).toMap(),
        throwsFormatException,
      );
    }
  });

  group('checkLocation', () {
    Future<IntegrityCheck> run(Object? reply) {
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'checkLocation');
        return reply;
      });
      return MobileHardeningKit().checkLocation();
    }

    Map<String, Object> wire(String id) => <String, Object>{
      'id': id,
      'outcome': 'observed',
      'reason': 'mock_flag_set',
      'evidence': <String, Object>{'checkedCount': 1},
    };

    test('decodes both platform IDs', () async {
      for (final id in ['android.location.mock', 'ios.location.simulated']) {
        final check = await run(wire(id));
        expect(check.id, id);
        expect(check.outcome, IntegrityCheckOutcome.observed);
      }
    });

    test('rejects a missing value and a report check ID', () async {
      await expectLater(run(null), throwsFormatException);
      await expectLater(run(wire('android.debuggable')), throwsFormatException);
    });
  });

  test('a report never accepts a location check', () {
    final raw = reportMap('observed');
    ((raw['checks']! as List<Object?>).last! as Map<Object?, Object?>)['id'] =
        'android.location.mock';
    expect(() => IntegrityReport.fromMap(raw), throwsFormatException);
  });

  group('challenge and payload', () {
    final challenge = 'Aa0_-' * 4;

    test('sends the challenge and exposes payload and hash', () async {
      Map<Object?, Object?>? sent;
      messenger.setMockMethodCallHandler(channel, (call) async {
        sent = call.arguments! as Map<Object?, Object?>;
        return reportMap('observed')
          ..['challenge'] = challenge
          ..['payload'] = '{"challenge":"x"}'
          ..['payloadSha256'] = '_-' * 21 + 'a';
      });
      final report = await MobileHardeningKit().report(challenge: challenge);
      expect(sent!['challenge'], challenge);
      expect(report.challenge, challenge);
      expect(report.payload, '{"challenge":"x"}');
      expect(report.payloadSha256, '_-' * 21 + 'a');
    });

    test('omits an absent challenge', () async {
      Map<Object?, Object?>? sent;
      messenger.setMockMethodCallHandler(channel, (call) async {
        sent = call.arguments! as Map<Object?, Object?>;
        return reportMap('observed');
      });
      final report = await MobileHardeningKit().report();
      expect(sent!.containsKey('challenge'), isFalse);
      expect(report.challenge, isNull);
    });

    test('accepts the length limits', () async {
      for (final value in <String>['a' * 16, 'a' * 128]) {
        messenger.setMockMethodCallHandler(
          channel,
          (_) async => reportMap('observed')
            ..['challenge'] = value
            ..['payload'] = 'p' * 262144,
        );
        final report = await MobileHardeningKit().report(challenge: value);
        expect(report.challenge, value);
      }
    });

    test('rejects an invalid challenge before the channel call', () async {
      var calls = 0;
      messenger.setMockMethodCallHandler(channel, (_) async {
        calls++;
        return reportMap('observed');
      });
      for (final value in <String>[
        '',
        'a' * 15,
        'a' * 129,
        '${'a' * 16}=',
        '${'a' * 16}\n',
      ]) {
        await expectLater(
          MobileHardeningKit().report(challenge: value),
          throwsFormatException,
        );
      }
      expect(calls, 0);
    });

    test('requires the reply challenge to equal the requested one', () {
      for (final (requested, reply) in <(String?, Object?)>[
        (challenge, null),
        (challenge, 'b' * 20),
        (null, challenge),
      ]) {
        final raw = reportMap('observed');
        if (reply != null) raw['challenge'] = reply;
        expect(
          () => IntegrityReport.fromMap(raw, challenge: requested),
          throwsFormatException,
        );
      }
      expect(
        () => IntegrityReport.fromMap(
          reportMap('observed')..['challenge'] = null,
        ),
        throwsFormatException,
      );
    });

    for (final (field, value) in <(String, Object?)>[
      ('payload', null),
      ('payload', 1),
      ('payload', 'p' * 262145),
      ('payloadSha256', null),
      ('payloadSha256', 'A' * 42),
      ('payloadSha256', 'A' * 44),
      ('payloadSha256', '${'A' * 42}='),
      ('payloadSha256', '${'A' * 42}+'),
    ]) {
      test('rejects invalid $field #${'$value'.hashCode}', () {
        final raw = reportMap('observed')..[field] = value;
        expect(() => IntegrityReport.fromMap(raw), throwsFormatException);
      });
    }
  });
}
