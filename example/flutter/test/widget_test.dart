import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mobile_hardening_kit_example/main.dart';
import 'package:mobile_hardening_kit_example/play_sample_client.dart';

class _ScriptedPlaySampleClient extends PlaySampleClient {
  _ScriptedPlaySampleClient(this.responses)
    : super(backend: null, cloudProjectNumber: null);

  final List<Object> responses;
  final List<(bool, List<String>)> submittedKitSnapshots =
      <(bool, List<String>)>[];

  @override
  Future<Map<String, Object?>> check({
    required String policy,
    required bool kitAvailable,
    required List<String> kitSignals,
  }) async {
    submittedKitSnapshots.add((kitAvailable, List<String>.of(kitSignals)));
    final response = responses.removeAt(0);
    if (response is Exception) throw response;
    return response as Map<String, Object?>;
  }
}

Map<String, Object?> _verifiedAllow() => <String, Object?>{
  'verification': 'verified',
  'policy': 'or',
  'verdicts': <String, Object?>{
    'appRecognition': 'PLAY_RECOGNIZED',
    'appLicensing': 'LICENSED',
    'deviceRecognition': <String>['MEETS_DEVICE_INTEGRITY'],
  },
  'risk': <String, String>{
    'kit': 'unavailable',
    'provider': 'notDetected',
    'combined': 'notDetected',
  },
  'decision': 'allow',
  'reasons': <String>[],
};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const methodChannel = MethodChannel('mobile_hardening_kit');
  const playChannel = MethodChannel(
    'mobile_hardening_kit_example/play_integrity',
  );
  const eventChannel = EventChannel('mobile_hardening_kit/events');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() {
    messenger.setMockMethodCallHandler(methodChannel, null);
    messenger.setMockMethodCallHandler(playChannel, null);
    messenger.setMockStreamHandler(eventChannel, null);
  });

  testWidgets('sample displays raw snapshot and stream records', (
    tester,
  ) async {
    messenger.setMockMethodCallHandler(
      methodChannel,
      (call) async => <Object?>[
        <String, Object?>{
          'type': 'instrumentation',
          'observedAt': '2026-01-02T03:04:05.000Z',
          'metadata': <String, Object?>{
            'artifacts': <String>['frida'],
            'tracerPort': 27042,
          },
        },
      ],
    );
    messenger.setMockStreamHandler(
      eventChannel,
      MockStreamHandler.inline(
        onListen: (arguments, events) {
          events.success(<String, Object?>{
            'type': 'screenCaptureActive',
            'observedAt': '2026-01-02T03:04:06.000Z',
            'metadata': <String, Object?>{'active': true},
          });
          events.success(<String, Object?>{
            'type': 'screenCaptureActive',
            'observedAt': '2026-01-02T03:04:07.000Z',
            'metadata': <String, Object?>{'active': false},
          });
        },
      ),
    );

    await tester.pumpWidget(const HardeningExampleApp());
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(
      find.byKey(const ValueKey<String>('snapshot-signals-json')),
      150,
      scrollable: find.byType(Scrollable).first,
    );
    final snapshotJson = tester
        .widget<SelectableText>(
          find.byKey(const ValueKey<String>('snapshot-signals-json')),
        )
        .data!;
    expect(snapshotJson, contains('"type": "instrumentation"'));
    expect(snapshotJson, contains('"artifacts": ['));
    expect(snapshotJson, isNot(contains('"confidence"')));

    await tester.scrollUntilVisible(
      find.byKey(const ValueKey<String>('stream-signals-json')),
      150,
      scrollable: find.byType(Scrollable).first,
    );
    final streamJson = tester
        .widget<SelectableText>(
          find.byKey(const ValueKey<String>('stream-signals-json')),
        )
        .data!;
    expect(streamJson, contains('"type": "screenCaptureActive"'));
    expect(
      streamJson.indexOf('"active": true'),
      lessThan(streamJson.indexOf('"active": false')),
    );
    expect(streamJson, isNot(contains('"confidence"')));
  });
  testWidgets('shows loading until the snapshot finishes', (tester) async {
    final pendingSnapshot = Completer<Object?>();
    messenger.setMockMethodCallHandler(
      methodChannel,
      (call) => pendingSnapshot.future,
    );
    messenger.setMockStreamHandler(
      eventChannel,
      MockStreamHandler.inline(onListen: (arguments, events) {}),
    );

    await tester.pumpWidget(const HardeningExampleApp());

    expect(find.byType(LinearProgressIndicator), findsOneWidget);
    final scanButtonFinder = find.ancestor(
      of: find.text('Scan now'),
      matching: find.byWidgetPredicate((widget) => widget is ButtonStyleButton),
    );
    final scanButton = tester.widget<ButtonStyleButton>(scanButtonFinder);
    expect(scanButton.onPressed, isNull);

    pendingSnapshot.complete(<Object?>[
      <String, Object?>{
        'type': 'emulator',
        'observedAt': '2026-01-02T03:04:05Z',
        'metadata': <String, Object?>{'indicatorCount': 2},
      },
    ]);
    await tester.pumpAndSettle();

    expect(find.byType(LinearProgressIndicator), findsNothing);
    expect(
      tester.widget<ButtonStyleButton>(scanButtonFinder).onPressed,
      isNotNull,
    );
    final snapshotJson = tester
        .widget<SelectableText>(
          find.byKey(const ValueKey<String>('snapshot-signals-json')),
        )
        .data!;
    expect(snapshotJson, contains('"type": "emulator"'));
  });

  testWidgets('shows snapshot errors and recovers on a later scan', (
    tester,
  ) async {
    var failFirstScan = true;
    messenger.setMockMethodCallHandler(methodChannel, (call) async {
      if (failFirstScan) {
        failFirstScan = false;
        throw PlatformException(
          code: 'scan_failed',
          message: 'snapshot unavailable',
        );
      }
      return <Object?>[
        <String, Object?>{'type': 'root', 'observedAt': '2026-01-02T03:04:05Z'},
      ];
    });
    messenger.setMockStreamHandler(
      eventChannel,
      MockStreamHandler.inline(onListen: (arguments, events) {}),
    );

    await tester.pumpWidget(const HardeningExampleApp());
    await tester.pumpAndSettle();

    expect(find.text('Signal collection failed'), findsOneWidget);
    expect(find.textContaining('snapshot unavailable'), findsOneWidget);

    await tester.tap(find.text('Scan now'));
    await tester.pumpAndSettle();

    expect(find.text('Signal collection failed'), findsNothing);
    final snapshotJson = tester
        .widget<SelectableText>(
          find.byKey(const ValueKey<String>('snapshot-signals-json')),
        )
        .data!;
    expect(snapshotJson, contains('"type": "root"'));
  });

  testWidgets('shows errors delivered by the event stream', (tester) async {
    final pendingSnapshot = Completer<Object?>();
    messenger.setMockMethodCallHandler(
      methodChannel,
      (call) => pendingSnapshot.future,
    );
    messenger.setMockStreamHandler(
      eventChannel,
      MockStreamHandler.inline(
        onListen: (arguments, events) {
          events.error(
            code: 'stream_disconnected',
            message: 'event source unavailable',
          );
        },
      ),
    );

    await tester.pumpWidget(const HardeningExampleApp());
    await tester.pump();

    expect(find.text('Signal collection failed'), findsOneWidget);
    expect(find.textContaining('stream_disconnected'), findsOneWidget);

    pendingSnapshot.complete(<Object?>[]);
    await tester.pumpAndSettle();
    expect(find.text('Signal collection failed'), findsOneWidget);
  });

  testWidgets('enabling protection is reflected and cleared on disposal', (
    tester,
  ) async {
    final protectionRequests = <Map<Object?, Object?>>[];
    messenger.setMockMethodCallHandler(methodChannel, (call) async {
      if (call.method == 'setScreenProtection') {
        final arguments = call.arguments as Map<Object?, Object?>;
        protectionRequests.add(arguments);
        return <String, Object?>{
          'captureBlocked': arguments['blockCapture'],
          'obscuresWhileCaptured': false,
          'obscuresAppSwitcher': arguments['obscureAppSwitcher'],
          'unavailable': arguments['blockCapture'] == true
              ? <Object?>['obscureWhileCaptured:apiLevel']
              : <Object?>[],
        };
      }
      return <Object?>[];
    });
    messenger.setMockStreamHandler(
      eventChannel,
      MockStreamHandler.inline(onListen: (arguments, events) {}),
    );

    await tester.pumpWidget(const HardeningExampleApp());
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey<String>('protection-toggle')));
    await tester.pumpAndSettle();

    expect(
      tester
          .widget<SwitchListTile>(
            find.byKey(const ValueKey<String>('protection-toggle')),
          )
          .value,
      isTrue,
    );
    expect(
      find.textContaining('obscureWhileCaptured:apiLevel'),
      findsOneWidget,
    );
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpAndSettle();

    expect(protectionRequests, <Map<Object?, Object?>>[
      <String, Object?>{
        'blockCapture': true,
        'obscureWhileCaptured': true,
        'obscureAppSwitcher': true,
      },
      <String, Object?>{
        'blockCapture': false,
        'obscureWhileCaptured': false,
        'obscureAppSwitcher': false,
      },
    ]);
  });

  testWidgets('keeps protection disabled and reports platform errors', (
    tester,
  ) async {
    messenger.setMockMethodCallHandler(methodChannel, (call) async {
      if (call.method == 'setScreenProtection') {
        throw PlatformException(
          code: 'protection_unavailable',
          message: 'window unavailable',
        );
      }
      return <Object?>[];
    });
    messenger.setMockStreamHandler(
      eventChannel,
      MockStreamHandler.inline(onListen: (arguments, events) {}),
    );

    await tester.pumpWidget(const HardeningExampleApp());
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey<String>('protection-toggle')));
    await tester.pumpAndSettle();

    expect(
      tester
          .widget<SwitchListTile>(
            find.byKey(const ValueKey<String>('protection-toggle')),
          )
          .value,
      isFalse,
    );
    expect(find.text('Signal collection failed'), findsOneWidget);
    expect(find.textContaining('protection_unavailable'), findsOneWidget);
  });

  testWidgets('interaction switches show applied state and clear on disposal', (
    tester,
  ) async {
    final requests = <Map<Object?, Object?>>[];
    var fail = false;
    messenger.setMockMethodCallHandler(methodChannel, (call) async {
      if (call.method == 'setInteractionProtection') {
        if (fail) throw PlatformException(code: 'interaction_failed');
        final arguments = call.arguments as Map<Object?, Object?>;
        requests.add(arguments);
        return <String, Object?>{
          'overlaysHidden': false,
          'obscuredTouchesFiltered': arguments['filterObscuredTouches'],
          'accessibilityRestricted': arguments['restrictAccessibility'],
          'unavailable': arguments['hideOverlays'] == true
              ? <Object?>['hideOverlays:apiLevel']
              : <Object?>[],
        };
      }
      return <Object?>[];
    });
    messenger.setMockStreamHandler(
      eventChannel,
      MockStreamHandler.inline(onListen: (arguments, events) {}),
    );
    Finder tile(String option) =>
        find.byKey(ValueKey<String>('interaction-$option'));
    Future<void> reveal(Finder finder, [double delta = 150]) async {
      await tester.scrollUntilVisible(
        finder,
        delta,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.pumpAndSettle();
    }

    Future<void> tap(String option) async {
      await reveal(tile(option));
      await tester.tap(tile(option));
      await tester.pumpAndSettle();
    }

    await tester.pumpWidget(const HardeningExampleApp());
    await tester.pumpAndSettle();
    await tap('hideOverlays');
    await tap('filterObscuredTouches');
    await tap('restrictAccessibility');

    for (final text in <String>[
      'Android 14+. Applied: yes.',
      'Android only. Applied: yes.',
      'Android 12+. Applied: no.',
    ]) {
      await reveal(find.text(text), -50);
      expect(find.text(text), findsOneWidget);
    }
    await reveal(find.textContaining('hideOverlays:apiLevel'), 50);
    expect(find.textContaining('hideOverlays:apiLevel'), findsOneWidget);
    await reveal(tile('restrictAccessibility'), -50);

    fail = true;
    await tester.tap(tile('restrictAccessibility'));
    await tester.pumpAndSettle();
    expect(
      tester.widget<SwitchListTile>(tile('restrictAccessibility')).value,
      isTrue,
    );

    fail = false;
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpAndSettle();
    expect(requests.map((r) => r.values.toList()), <List<bool>>[
      <bool>[true, false, false],
      <bool>[true, true, false],
      <bool>[true, true, true],
      <bool>[false, false, false],
    ]);
  });

  testWidgets('does not update a disposed screen when a scan completes', (
    tester,
  ) async {
    final pendingSnapshot = Completer<Object?>();
    messenger.setMockMethodCallHandler(
      methodChannel,
      (call) => pendingSnapshot.future,
    );
    messenger.setMockStreamHandler(
      eventChannel,
      MockStreamHandler.inline(onListen: (arguments, events) {}),
    );

    await tester.pumpWidget(const HardeningExampleApp());
    await tester.pumpWidget(const SizedBox.shrink());
    pendingSnapshot.complete(<Object?>[]);
    await tester.pump();

    expect(tester.takeException(), isNull);
  });

  testWidgets(
    'sample check explains unconfigured state without affecting kit',
    (tester) async {
      messenger.setMockMethodCallHandler(
        methodChannel,
        (call) async => <Object?>[],
      );
      messenger.setMockStreamHandler(
        eventChannel,
        MockStreamHandler.inline(onListen: (arguments, events) {}),
      );
      await tester.pumpWidget(const HardeningExampleApp());
      await tester.pumpAndSettle();

      final checkButton = find.byKey(const ValueKey<String>('check-sample'));
      await tester.scrollUntilVisible(
        checkButton,
        400,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.tap(checkButton);
      await tester.pumpAndSettle();

      expect(find.text('Sample check unavailable'), findsOneWidget);
      expect(find.byKey(const ValueKey<String>('sample-result')), findsNothing);
    },
  );

  test('response parser rejects unknown verdicts and binding separates availability', () {
    final unknownVerdict = _verifiedAllow()
      ..['verdicts'] = <String, Object?>{
        'appRecognition': 'UNRECOGNIZED_ACCOUNT',
        'appLicensing': 'LICENSED',
        'deviceRecognition': <String>['MEETS_DEVICE_INTEGRITY'],
      };
    expect(
      () =>
          PlaySampleClient.parseResponse(200, jsonEncode(unknownVerdict), 'or'),
      throwsA(isA<PlaySampleException>()),
    );
    expect(
      PlaySampleClient.canonical(
        requestId: 'a' * 32,
        policy: 'or',
        kitAvailable: false,
        kitSignals: const <String>[],
      ),
      isNot(
        PlaySampleClient.canonical(
          requestId: 'a' * 32,
          policy: 'or',
          kitAvailable: true,
          kitSignals: const <String>[],
        ),
      ),
    );
  });

  testWidgets(
    'later provider error clears allow and submits unknown snapshot',
    (tester) async {
      var snapshotCalls = 0;
      messenger.setMockMethodCallHandler(methodChannel, (call) async {
        snapshotCalls++;
        if (snapshotCalls == 3) {
          throw PlatformException(code: 'snapshot_error');
        }
        return <Object?>[
          <String, Object?>{
            'type': 'externalDisplay',
            'observedAt': '2026-10-13T00:00:00Z',
            'metadata': <String, Object?>{},
          },
        ];
      });
      messenger.setMockStreamHandler(
        eventChannel,
        MockStreamHandler.inline(onListen: (arguments, events) {}),
      );
      final client = _ScriptedPlaySampleClient(<Object>[
        _verifiedAllow(),
        const PlaySampleException('Provider unavailable'),
      ]);
      await tester.pumpWidget(
        MaterialApp(home: SignalExplorerPage(sampleClient: client)),
      );
      await tester.pumpAndSettle();
      final checkButton = find.byKey(const ValueKey<String>('check-sample'));
      await tester.scrollUntilVisible(
        checkButton,
        400,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.tap(checkButton);
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey<String>('sample-result')),
        findsOneWidget,
      );

      await tester.tap(checkButton);
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey<String>('sample-result')), findsNothing);
      expect(client.submittedKitSnapshots[0].$1, isTrue);
      expect(client.submittedKitSnapshots[0].$2, <String>['externalDisplay']);
      expect(client.submittedKitSnapshots[1].$1, isFalse);
      expect(client.submittedKitSnapshots[1].$2, isEmpty);
    },
  );

  group('integrity monitor section', () {
    const integrityChannel = EventChannel(
      'mobile_hardening_kit/integrity_events',
    );
    const toggleKey = ValueKey<String>('integrity-monitor-toggle');
    const checkNowKey = ValueKey<String>('integrity-check-now');

    late List<MethodCall> calls;
    late List<Object?> listenArguments;
    late int cancels;
    MockStreamHandlerEventSink? sink;

    Map<String, Object?> event(
      String type,
      String change,
      String trigger, {
      List<String> techniques = const <String>[],
      List<String> artifacts = const <String>[],
      String observedAt = '2026-01-02T03:04:05.123Z',
    }) => <String, Object?>{
      'type': type,
      'observedAt': observedAt,
      'metadata': <String, Object?>{
        'change': change,
        'trigger': trigger,
        'techniques': techniques,
        'artifacts': artifacts,
      },
    };

    setUp(() {
      calls = <MethodCall>[];
      listenArguments = <Object?>[];
      cancels = 0;
      sink = null;
      messenger.setMockMethodCallHandler(methodChannel, (call) async {
        calls.add(call);
        return call.method == 'snapshot' ? <Object?>[] : null;
      });
      messenger.setMockStreamHandler(
        eventChannel,
        MockStreamHandler.inline(onListen: (arguments, events) {}),
      );
      messenger.setMockStreamHandler(
        integrityChannel,
        MockStreamHandler.inline(
          onListen: (arguments, events) {
            listenArguments.add(arguments);
            sink = events;
            events.success(
              event(
                'instrumentation',
                'detected',
                'start',
                techniques: <String>['maps', 'threadName'],
                artifacts: <String>['/data/frida-agent.so'],
              ),
            );
          },
          onCancel: (arguments) => cancels++,
        ),
      );
    });

    tearDown(() {
      messenger.setMockStreamHandler(integrityChannel, null);
    });

    // Event-channel messages take several async hops, with no frame in between.
    Future<void> settle(WidgetTester tester) async {
      await tester.pumpAndSettle();
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 20)),
      );
      await tester.pumpAndSettle();
    }

    Future<void> pumpApp(WidgetTester tester) async {
      await tester.binding.setSurfaceSize(const Size(800, 4000));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(const HardeningExampleApp());
      await settle(tester);
    }

    String text(WidgetTester tester, String key) =>
        tester.widget<Text>(find.byKey(ValueKey<String>(key))).data!;

    testWidgets('starts stopped with a disabled check-now button', (
      tester,
    ) async {
      await pumpApp(tester);

      expect(tester.widget<SwitchListTile>(find.byKey(toggleKey)).value, false);
      expect(
        tester.widget<ButtonStyleButton>(find.byKey(checkNowKey)).onPressed,
        isNull,
      );
      expect(
        find.byKey(const ValueKey<String>('integrity-events-empty')),
        findsOneWidget,
      );
      expect(text(tester, 'integrity-events-count'), 'Integrity events: 0');
      expect(listenArguments, isEmpty);
    });

    testWidgets('toggle subscribes and lists the event fields', (tester) async {
      await pumpApp(tester);

      await tester.tap(find.byKey(toggleKey));
      await settle(tester);

      expect(listenArguments, hasLength(1));
      final arguments = listenArguments.single! as Map<Object?, Object?>;
      expect(arguments['intervalMs'], 30000);
      expect(arguments['checkOnResume'], true);
      expect(tester.widget<SwitchListTile>(find.byKey(toggleKey)).value, true);
      expect(text(tester, 'integrity-events-count'), 'Integrity events: 1');
      expect(
        find.byKey(const ValueKey<String>('integrity-events-empty')),
        findsNothing,
      );
      expect(
        text(tester, 'integrity-event-0-title'),
        'instrumentation · detected',
      );
      expect(text(tester, 'integrity-event-0-type'), 'type: instrumentation');
      expect(text(tester, 'integrity-event-0-change'), 'change: detected');
      expect(text(tester, 'integrity-event-0-trigger'), 'trigger: start');
      expect(
        text(tester, 'integrity-event-0-techniques'),
        'techniques: maps, threadName',
      );
      expect(
        text(tester, 'integrity-event-0-artifacts'),
        'artifacts: /data/frida-agent.so',
      );
      expect(
        text(tester, 'integrity-event-0-observedAt'),
        'observedAt: 2026-01-02T03:04:05.123Z',
      );
    });

    testWidgets('lists newest first and shows dashes for empty lists', (
      tester,
    ) async {
      await pumpApp(tester);
      await tester.tap(find.byKey(toggleKey));
      await settle(tester);

      sink!.success(event('root', 'cleared', 'manual'));
      await settle(tester);

      expect(text(tester, 'integrity-event-1-title'), 'root · cleared');
      expect(text(tester, 'integrity-event-1-techniques'), 'techniques: -');
      expect(text(tester, 'integrity-event-1-artifacts'), 'artifacts: -');
      final newest = tester.getTopLeft(
        find.byKey(const ValueKey<String>('integrity-event-1')),
      );
      final oldest = tester.getTopLeft(
        find.byKey(const ValueKey<String>('integrity-event-0')),
      );
      expect(newest.dy, lessThan(oldest.dy));
    });

    testWidgets('missing metadata renders dashes', (tester) async {
      await pumpApp(tester);
      await tester.tap(find.byKey(toggleKey));
      await settle(tester);

      sink!.success(<String, Object?>{
        'type': 'emulator',
        'observedAt': '2026-01-02T03:04:05Z',
      });
      await settle(tester);

      expect(text(tester, 'integrity-event-1-title'), 'emulator · -');
      expect(text(tester, 'integrity-event-1-trigger'), 'trigger: -');
    });

    testWidgets('the selected interval is sent and locked while running', (
      tester,
    ) async {
      await pumpApp(tester);
      await tester.tap(
        find.byKey(const ValueKey<String>('integrity-interval-selector')),
      );
      await settle(tester);
      await tester.tap(find.text('5 s').last);
      await settle(tester);

      await tester.tap(find.byKey(toggleKey));
      await settle(tester);

      expect(
        (listenArguments.single! as Map<Object?, Object?>)['intervalMs'],
        5000,
      );
      expect(find.text('Running every 5 s'), findsOneWidget);
      final selector = tester.widget<DropdownButtonFormField<int>>(
        find.byKey(const ValueKey<String>('integrity-interval-selector')),
      );
      expect(selector.onChanged, isNull);
    });

    testWidgets('check now calls the method only while monitoring', (
      tester,
    ) async {
      await pumpApp(tester);
      await tester.tap(find.byKey(toggleKey));
      await settle(tester);

      await tester.tap(find.byKey(checkNowKey));
      await settle(tester);

      expect(calls.where((c) => c.method == 'checkIntegrityNow'), hasLength(1));
      expect(
        find.byKey(const ValueKey<String>('integrity-error')),
        findsNothing,
      );
    });

    testWidgets('check now failures are shown', (tester) async {
      messenger.setMockMethodCallHandler(methodChannel, (call) async {
        if (call.method == 'checkIntegrityNow') {
          throw PlatformException(code: 'check_failed', message: 'no monitor');
        }
        return <Object?>[];
      });
      await pumpApp(tester);
      await tester.tap(find.byKey(toggleKey));
      await settle(tester);

      await tester.tap(find.byKey(checkNowKey));
      await settle(tester);

      expect(
        find.byKey(const ValueKey<String>('integrity-error')),
        findsOneWidget,
      );
      expect(find.textContaining('check_failed'), findsOneWidget);
    });

    testWidgets('stream errors are shown and cleared on restart', (
      tester,
    ) async {
      await pumpApp(tester);
      await tester.tap(find.byKey(toggleKey));
      await settle(tester);

      sink!.error(code: 'monitor_failed', message: 'native monitor stopped');
      await settle(tester);
      expect(find.textContaining('monitor_failed'), findsOneWidget);

      await tester.tap(find.byKey(toggleKey));
      await settle(tester);
      expect(
        find.byKey(const ValueKey<String>('integrity-error')),
        findsNothing,
      );
    });

    testWidgets(
      'toggling off cancels the subscription and disables check now',
      (tester) async {
        await pumpApp(tester);
        await tester.tap(find.byKey(toggleKey));
        await settle(tester);

        await tester.tap(find.byKey(toggleKey));
        await settle(tester);

        expect(cancels, 1);
        expect(
          tester.widget<SwitchListTile>(find.byKey(toggleKey)).value,
          false,
        );
        expect(
          tester.widget<ButtonStyleButton>(find.byKey(checkNowKey)).onPressed,
          isNull,
        );
        expect(text(tester, 'integrity-events-count'), 'Integrity events: 1');
      },
    );

    testWidgets('clear empties the list', (tester) async {
      await pumpApp(tester);
      await tester.tap(find.byKey(toggleKey));
      await settle(tester);

      await tester.tap(
        find.byKey(const ValueKey<String>('integrity-events-clear')),
      );
      await settle(tester);

      expect(text(tester, 'integrity-events-count'), 'Integrity events: 0');
      expect(
        find.byKey(const ValueKey<String>('integrity-events-empty')),
        findsOneWidget,
      );
    });

    testWidgets('keeps only the latest 50 events', (tester) async {
      await pumpApp(tester);
      await tester.tap(find.byKey(toggleKey));
      await settle(tester);

      for (var i = 0; i < 55; i++) {
        sink!.success(event('root', 'changed', 'interval'));
      }
      await settle(tester);

      expect(text(tester, 'integrity-events-count'), 'Integrity events: 50');
    });

    testWidgets('disposing the page cancels a running monitor', (tester) async {
      await pumpApp(tester);
      await tester.tap(find.byKey(toggleKey));
      await settle(tester);

      await tester.pumpWidget(const SizedBox());
      await settle(tester);

      expect(cancels, 1);
    });
  });
  group('runtime integrity report', () {
    const refreshKey = ValueKey<String>('refresh-report');
    const signerKey = ValueKey<String>(
      'report-android.signer.matches_expected',
    );
    late Completer<Object?> pending;
    late int reportCalls;
    Object? snapshotError;

    Map<String, Object?> report({
      String signerOutcome = 'not_configured',
      List<Object?> signals = const <Object?>[],
    }) => <String, Object?>{
      'schema': 'mhk/integrity-report@1',
      'observedAt': '2026-11-06T12:00:00.000Z',
      'signals': signals,
      'checks': <Object?>[
        <String, Object?>{
          'id': 'android.signer.matches_expected',
          'outcome': signerOutcome,
          'reason': 'Signer comparison result',
          'evidence': <String, Object?>{'source': 'sample'},
        },
        <String, Object?>{
          'id': 'android.install_source.matches_expected',
          'outcome': 'not_configured',
          'reason': 'No installer baseline',
          'evidence': <String, Object?>{},
        },
        <String, Object?>{
          'id': 'android.native_libraries.match_expected',
          'outcome': 'not_configured',
          'reason': 'No native library baseline',
          'evidence': <String, Object?>{},
        },
        <String, Object?>{
          'id': 'ios.bundled_images.match_expected',
          'outcome': 'unsupported',
          'reason': 'Not available on Android',
          'evidence': <String, Object?>{},
        },
        <String, Object?>{
          'id': 'android.debuggable',
          'outcome': 'unsupported',
          'reason': 'platform',
          'evidence': <String, Object?>{},
        },
        <String, Object?>{
          'id': 'android.app.virtual_host',
          'outcome': 'unsupported',
          'reason': 'platform',
          'evidence': <String, Object?>{},
        },
        <String, Object?>{
          'id': 'android.app.secondary_profile',
          'outcome': 'unsupported',
          'reason': 'platform',
          'evidence': <String, Object?>{},
        },
        <String, Object?>{
          'id': 'ios.signing_identity.matches_expected',
          'outcome': 'unsupported',
          'reason': 'platform',
          'evidence': <String, Object?>{},
        },
        <String, Object?>{
          'id': 'android.accessibility.control_risk',
          'outcome': 'unsupported',
          'reason': 'platform',
          'evidence': <String, Object?>{},
        },
        <String, Object?>{
          'id': 'android.signer.apk_consistent',
          'outcome': 'unsupported',
          'reason': 'platform',
          'evidence': <String, Object?>{},
        },
      ],
      'payload': '{}',
      'payloadSha256': 'A' * 43,
    };

    setUp(() {
      reportCalls = 0;
      snapshotError = null;
      messenger.setMockMethodCallHandler(methodChannel, (call) async {
        if (call.method == 'report') {
          reportCalls++;
          return pending.future;
        }
        if (call.method == 'snapshot') {
          if (snapshotError case final error?) throw error;
          return <Object?>[];
        }
        return null;
      });
      messenger.setMockStreamHandler(
        eventChannel,
        MockStreamHandler.inline(onListen: (arguments, events) {}),
      );
    });

    Future<void> pumpApp(WidgetTester tester) async {
      pending = Completer<Object?>();
      await tester.pumpWidget(const HardeningExampleApp());
      await tester.pumpAndSettle();
    }

    Future<void> refresh(WidgetTester tester) async {
      await tester.tap(find.byKey(refreshKey));
      await tester.pump();
    }

    testWidgets('refresh remains single-flight until completion', (
      tester,
    ) async {
      await pumpApp(tester);
      expect(reportCalls, 0);
      final refreshAction = tester
          .widget<FilledButton>(find.byKey(refreshKey))
          .onPressed!;

      await refresh(tester);
      // A retained callback must also refuse overlap, not just a disabled button.
      refreshAction();
      await tester.pump();

      expect(reportCalls, 1);
      expect(
        tester.widget<FilledButton>(find.byKey(refreshKey)).onPressed,
        isNull,
      );
      expect(find.byType(LinearProgressIndicator), findsOneWidget);

      pending.complete(report());
      await tester.pumpAndSettle();

      expect(find.byType(LinearProgressIndicator), findsNothing);
      expect(
        tester.widget<FilledButton>(find.byKey(refreshKey)).onPressed,
        isNotNull,
      );
    });

    for (final outcome in <String>[
      'observed',
      'not_detected',
      'not_configured',
      'unavailable',
      'unsupported',
      'error',
    ]) {
      testWidgets('preserves $outcome with its reason and evidence', (
        tester,
      ) async {
        await pumpApp(tester);
        await refresh(tester);
        pending.complete(report(signerOutcome: outcome));
        await tester.pumpAndSettle();

        final check = tester.widget<ListTile>(find.byKey(signerKey));
        expect(
          (check.subtitle! as Text).data,
          '$outcome: Signer comparison result\nEvidence: {"source":"sample"}',
        );
        expect(find.text('Report unavailable'), findsNothing);
      });
    }

    testWidgets('empty observations do not imply a configured baseline', (
      tester,
    ) async {
      await pumpApp(tester);
      await refresh(tester);
      pending.complete(report());
      await tester.pumpAndSettle();

      for (final id in <String>[
        'android.signer.matches_expected',
        'android.install_source.matches_expected',
        'android.native_libraries.match_expected',
      ]) {
        final checkFinder = find.byKey(ValueKey<String>('report-$id'));
        await tester.scrollUntilVisible(
          checkFinder,
          150,
          scrollable: find.byType(Scrollable).first,
        );
        final check = tester.widget<ListTile>(checkFinder);
        expect((check.subtitle! as Text).data, startsWith('not_configured:'));
      }
    });

    testWidgets('retains raw report observations alongside check evidence', (
      tester,
    ) async {
      await pumpApp(tester);
      await refresh(tester);
      pending.complete(
        report(
          signerOutcome: 'observed',
          signals: <Object?>[
            <String, Object?>{
              'type': 'instrumentation',
              'observedAt': '2026-11-06T12:00:00.000Z',
              'metadata': <String, Object?>{'tool': 'sample'},
            },
          ],
        ),
      );
      await tester.pumpAndSettle();

      const signalsKey = ValueKey<String>('report-signals-json');
      await tester.scrollUntilVisible(
        find.byKey(signalsKey),
        150,
        scrollable: find.byType(Scrollable).first,
      );
      final signals = jsonDecode(
        tester.widget<SelectableText>(find.byKey(signalsKey)).data!,
      ) as List<dynamic>;
      expect(signals, <Object?>[
        <String, Object?>{
          'type': 'instrumentation',
          'observedAt': '2026-11-06T12:00:00.000Z',
          'metadata': <String, Object?>{'tool': 'sample'},
        },
      ]);
    });

    testWidgets(
      'failure clears stale results and retry keeps errors separate',
      (tester) async {
        snapshotError = PlatformException(
          code: 'snapshot_failed',
          message: 'snapshot failure',
        );
        await pumpApp(tester);
        await refresh(tester);
        pending.complete(report());
        await tester.pumpAndSettle();
        expect(find.byKey(signerKey), findsOneWidget);

        pending = Completer<Object?>();
        await refresh(tester);
        pending.completeError(
          PlatformException(code: 'report_failed', message: 'native failure'),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(signerKey), findsNothing);
        expect(find.textContaining('native failure'), findsOneWidget);
        expect(find.textContaining('snapshot failure'), findsOneWidget);

        pending = Completer<Object?>();
        await refresh(tester);
        expect(find.text('Report unavailable'), findsNothing);
        expect(find.textContaining('snapshot failure'), findsOneWidget);
        pending.complete(report());
        await tester.pumpAndSettle();

        expect(find.byKey(signerKey), findsOneWidget);
        expect(find.text('Report unavailable'), findsNothing);
        await tester.scrollUntilVisible(
          find.textContaining('snapshot failure'),
          150,
          scrollable: find.byType(Scrollable).first,
        );
        expect(find.textContaining('snapshot failure'), findsOneWidget);
      },
    );

    for (final fails in <bool>[false, true]) {
      testWidgets('ignores ${fails ? 'failure' : 'success'} after disposal', (
        tester,
      ) async {
        await pumpApp(tester);
        await refresh(tester);
        await tester.pumpWidget(const SizedBox.shrink());

        if (fails) {
          pending.completeError(PlatformException(code: 'report_failed'));
        } else {
          pending.complete(report());
        }
        await tester.pumpAndSettle();

        expect(tester.takeException(), isNull);
      });
    }
  });
}
