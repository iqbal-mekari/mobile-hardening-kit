import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mhk_bulwark_dashboard/api_client.dart';
import 'package:mhk_bulwark_dashboard/main.dart';

class FakeApi implements WorkbenchApi {
  bool fail = false;
  bool includeDecompile = false;
  bool allowReadFile = false;
  bool includeJob = false;
  Future<JobData>? pendingJobResponse;
  Future<List<JobData>>? pendingJobsResponse;
  FileData? alternateFile;
  final fileResponses = <WireId, Future<FileContent>>{};
  bool readyPreflight = false;
  int createJobCalls = 0;
  int cancelCalls = 0;
  int consentCalls = 0;
  bool failCapabilities = false;
  bool brokenTool = false;
  JobState jobState = JobState.running;
  Operation jobOperation = Operation.simulate;
  WireId? approvedJobId;
  int releaseUploadCalls = 0;
  int uploadCalls = 0;
  List<String> uploadedSelection = const [];
  int successfulUploadCalls = 0;
  ArtifactData? uploadedArtifact;
  int toolPlanCalls = 0;
  int installCalls = 0;
  String? requestedToolPlan;
  int preflightCalls = 0;
  SessionData state = const SessionData();
  static final artifact = ArtifactData(
    id: const WireId('artifact-1'),
    kind: 'APK',
    appId: 'org.example.app',
    sha256: List.filled(64, 'a').join(),
    platform: 'android',
    signingIdentity: 'test-cert',
    variantSha256: List.filled(64, 'd').join(),
    selectedAPKs: const [
      'bundle/base.apk',
      'bundle/split_config.arm64_v8a.apk',
    ],
  );
  JobData _job(WireId id, JobState state, Operation operation) => JobData(
    id: id,
    state: state,
    request: JobRequest(
      operation: operation,
      artifactId: artifact.id,
      deviceId: operation == Operation.simulate
          ? const WireId('device-1')
          : null,
      scenarioId: operation == Operation.simulate
          ? const WireId('scenario-1')
          : null,
    ),
    message: state.wire,
  );
  @override
  Future<SessionData> session() async => state;
  @override
  Future<CapabilitiesData> capabilities() async {
    if (failCapabilities) {
      throw const ApiException(
        503,
        'capabilities_unavailable',
        'Capability discovery unavailable.',
      );
    }
    return const CapabilitiesData();
  }

  @override
  Future<List<ArtifactData>> artifacts() async =>
      List.unmodifiable([uploadedArtifact ?? artifact]);
  @override
  Future<ArtifactData> upload({List<String> selectedAPKs = const []}) async {
    uploadCalls++;
    uploadedSelection = List.unmodifiable(selectedAPKs);
    if (selectedAPKs.isEmpty) {
      throw ApiException(
        422,
        'apk_selection_required',
        'Choose APK members.',
        details: {
          'candidates': [
            {
              'path': 'bundle/base.apk',
              'sha256': List.filled(64, 'b').join(),
              'split_id': '',
              'module': '',
              'abis': <String>[],
              'min_sdk': 24,
              'target_sdk': 35,
              'base': true,
            },
            {
              'path': 'bundle/split_config.arm64_v8a.apk',
              'sha256': List.filled(64, 'c').join(),
              'split_id': 'config.arm64_v8a',
              'module': 'base',
              'abis': ['arm64-v8a'],
              'min_sdk': 24,
              'target_sdk': 35,
              'base': false,
            },
          ],
        },
      );
    }
    successfulUploadCalls++;
    final imported = ArtifactData(
      id: artifact.id,
      kind: artifact.kind,
      appId: artifact.appId,
      sha256: artifact.sha256,
      platform: artifact.platform,
      signingIdentity: artifact.signingIdentity,
      variantSha256: artifact.variantSha256,
      selectedAPKs: selectedAPKs,
    );
    uploadedArtifact = imported;
    return imported;
  }

  @override
  void releaseUpload() => releaseUploadCalls++;

  @override
  Future<JobData> createJob(JobRequest request) async {
    createJobCalls++;
    if (fail) {
      throw const ApiException(
        503,
        'backend_unavailable',
        'Analysis backend unavailable.',
      );
    }
    return JobData(
      id: const WireId('job-local'),
      state: JobState.queued,
      request: request,
    );
  }

  @override
  Future<List<JobData>> jobs() async {
    if (pendingJobsResponse != null) return pendingJobsResponse!;
    if (includeDecompile) {
      return List.unmodifiable([
        _job(
          const WireId('decompile-1'),
          JobState.succeeded,
          Operation.decompile,
        ),
      ]);
    }
    if (includeJob) {
      return List.unmodifiable([
        _job(const WireId('job-local'), jobState, jobOperation),
      ]);
    }
    return const [];
  }

  @override
  Future<JobData> job(WireId id) async {
    final response = pendingJobResponse;
    if (response != null) return response;
    return _job(id, jobState, jobOperation);
  }

  @override
  Future<JobData> cancel(WireId id) async {
    cancelCalls++;
    jobState = JobState.restoring;
    return _job(id, jobState, jobOperation);
  }

  @override
  Future<ReportData> report(WireId id) async => ReportData(
    id: const WireId('report-1'),
    artifact: (
      id: artifact.id,
      sha256: artifact.sha256,
      variantSha256: artifact.variantSha256,
      appId: artifact.appId,
      platform: artifact.platform,
      architectures: const [],
      version: '',
      build: '',
      signing: null,
    ),
    operation: Operation.simulate,
    outcome: Outcome.unavailable,
    checks: const [],
    findings: const [],
    limitations: const [],
    generatedAt: '2026-11-06T00:00:00Z',
  );
  @override
  Future<List<CatalogEntry>> catalog() async => const [];
  @override
  Future<List<ScenarioData>> scenarios() async => const [];
  @override
  Future<PreflightData> preflight(
    WireId artifactId,
    WireId deviceId,
    WireId scenarioId,
  ) async {
    preflightCalls++;
    if (readyPreflight) {
      return PreflightData(
        ready: true,
        checks: const [],
        target: (
          appId: artifact.appId,
          artifactSha256: artifact.sha256,
          variantSha256: artifact.variantSha256,
          selectedAPKs: artifact.selectedAPKs,
          signingIdentity: artifact.signingIdentity,
          signerAcknowledged: false,
        ),
        actions: const ['simulate:native_library_discrepancy'],
        restorationPlan: 'restore the prior device state',
      );
    }
    return const PreflightData(
      ready: false,
      checks: [],
      target: (
        appId: '',
        artifactSha256: '',
        variantSha256: '',
        selectedAPKs: [],
        signingIdentity: '',
        signerAcknowledged: false,
      ),
      actions: [],
      restorationPlan: '',
    );
  }

  @override
  Future<List<FindingData>> findings(WireId id) async => const [];
  @override
  Future<List<FileData>> files(WireId id) async => includeDecompile
      ? [
          (
            id: const WireId('file-1'),
            path: allowReadFile
                ? 'resources/AndroidManifest.xml'
                : 'src/Main.java',
            sha256: List.filled(64, 'e').join(),
            classification: 'Java reconstruction',
            size: 10,
          ),
          ?alternateFile,
        ]
      : const [];
  @override
  Future<FileContent> readFile(WireId id, {int start = 0}) async {
    if (!allowReadFile) {
      throw const ApiException(
        403,
        'source_access_required',
        'Source access is restricted.',
      );
    }
    final response = fileResponses[id];
    if (response != null) return response;
    return (
      id: id,
      path: 'resources/AndroidManifest.xml',
      startLine: 1,
      text: '<manifest package="org.example.app">',
      truncated: false,
    );
  }

  @override
  Future<ConsentData> consent(ConsentRequest request) async {
    consentCalls++;
    approvedJobId = request.jobId;
    if (request.jobId != null) jobState = JobState.queued;
    return (id: const WireId('consent-1'));
  }

  @override
  Future<InstallationData> install(String tool) async {
    installCalls++;
    return const InstallationData(
      id: WireId('install-1'),
      state: InstallationState.queued,
    );
  }

  @override
  Future<InstallationData> installation(WireId id) async =>
      InstallationData(id: id, state: InstallationState.succeeded);
  @override
  Future<ToolPlanData> toolPlan(String name) async {
    toolPlanCalls++;
    requestedToolPlan = name;
    if (brokenTool) {
      throw const ApiException(
        404,
        'tool_plan_unavailable',
        'No pinned installation plan is configured.',
      );
    }
    return ToolPlanData(tool: name, installable: false);
  }

  @override
  Future<SearchData> searchFiles(WireId jobId, String query) async =>
      const SearchData([]);
  @override
  Future<void> bootstrap(String secret) async {}
  @override
  void eraseBootstrapFragment() {}
  @override
  void downloadReport(String filename, String content) {}
}

void main() {
  testWidgets(
    'waiting job remains reviewable during background refresh and detail load',
    (tester) async {
      final api = FakeApi()
        ..state = const SessionData(authenticated: true, role: 'operator')
        ..includeJob = true
        ..jobState = JobState.waitingForConsent
        ..readyPreflight = true;
      await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Jobs'));
      await tester.pumpAndSettle();
      expect(find.text('simulate · waiting_for_consent'), findsOneWidget);

      api.pendingJobsResponse = Completer<List<JobData>>().future;
      api.pendingJobResponse = Completer<JobData>().future;
      await tester.pump(const Duration(seconds: 3));
      await tester.pump();

      await tester.tap(find.text('simulate · waiting_for_consent'));
      await tester.pump();
      expect(find.text('Review and approve waiting job'), findsOneWidget);
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(
                FilledButton,
                'Review and approve waiting job',
              ),
            )
            .onPressed,
        isNotNull,
      );
      await tester.tap(find.text('Review and approve waiting job'));
      await tester.pumpAndSettle();
      expect(api.preflightCalls, 1);

      final semantics = tester.ensureSemantics();
      try {
        final scope = tester.getSemantics(
          find.bySemanticsLabel(RegExp(r'App: org\.example\.app')),
        );
        expect(
          scope.label,
          contains('Variant SHA-256: ${FakeApi.artifact.variantSha256}'),
        );
        expect(
          scope.label,
          contains(
            'Selected APK members: bundle/base.apk, bundle/split_config.arm64_v8a.apk',
          ),
        );
        await tester.tap(find.text('Refuse'));
        await tester.pumpAndSettle();
        expect(api.consentCalls, 0);
        expect(api.createJobCalls, 0);
      } finally {
        semantics.dispose();
      }
    },
  );
  testWidgets(
    'refusing APK candidate selection releases upload without retry',
    (tester) async {
      final api = FakeApi()
        ..state = const SessionData(authenticated: true, role: 'operator');
      await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('import-artifact')));
      await tester.pumpAndSettle();
      expect(find.text('bundle/base.apk'), findsOneWidget);
      expect(find.text('bundle/split_config.arm64_v8a.apk'), findsOneWidget);
      expect(api.uploadCalls, 1);
      await tester.tap(find.text('Refuse'));
      await tester.pumpAndSettle();
      expect(api.uploadCalls, 1);
      expect(api.releaseUploadCalls, 2);
      expect(api.consentCalls, 0);
      expect(api.createJobCalls, 0);
      expect(api.successfulUploadCalls, 0);
      expect(find.text('Artifact imported'), findsNothing);
    },
  );
  testWidgets('explicit APK candidate selection retries retained upload', (
    tester,
  ) async {
    final api = FakeApi()
      ..state = const SessionData(authenticated: true, role: 'operator');
    await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('import-artifact')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('bundle/base.apk'));
    await tester.pump();
    await tester.tap(find.text('bundle/split_config.arm64_v8a.apk'));
    await tester.pump();
    expect(
      tester
          .widget<FilledButton>(
            find.widgetWithText(FilledButton, 'Import selected APKs'),
          )
          .onPressed,
      isNotNull,
    );
    await tester.tap(find.text('Import selected APKs'));
    await tester.pumpAndSettle();
    expect(api.uploadCalls, 2);
    expect(api.uploadedSelection, [
      'bundle/base.apk',
      'bundle/split_config.arm64_v8a.apk',
    ]);
    expect(find.text('Artifact imported'), findsOneWidget);
    expect(api.successfulUploadCalls, 1);
    await tester.tap(find.text('Run detection'));
    await tester.pumpAndSettle();
    final semantics = tester.ensureSemantics();
    try {
      final scope = tester.getSemantics(
        find.bySemanticsLabel(RegExp(r'App: org\.example\.app')),
      );
      expect(
        scope.label,
        contains('Variant SHA-256: ${FakeApi.artifact.variantSha256}'),
      );
      expect(
        scope.label,
        contains(
          'Selected APK members: bundle/base.apk, bundle/split_config.arm64_v8a.apk',
        ),
      );
      await tester.tap(find.text('Refuse'));
      await tester.pumpAndSettle();
      expect(api.consentCalls, 0);
      expect(api.createJobCalls, 0);
    } finally {
      semantics.dispose();
    }
  });
  testWidgets('unauthenticated operators cannot upload or simulate', (
    tester,
  ) async {
    final api = FakeApi();
    await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<FilledButton>(find.byKey(const ValueKey('import-artifact')))
          .onPressed,
      isNull,
    );
    expect(api.uploadCalls, 0);
    await tester.tap(find.text('Simulate'));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<FilledButton>(
            find.byKey(const ValueKey('simulation-preflight')),
          )
          .onPressed,
      isNull,
    );
    expect(api.preflightCalls, 0);
    expect(api.consentCalls, 0);
    expect(api.createJobCalls, 0);
  });
  testWidgets('refusing scoped analysis creates neither consent nor job', (
    tester,
  ) async {
    final api = FakeApi()
      ..state = const SessionData(authenticated: true, role: 'operator');
    await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
    await tester.pumpAndSettle();
    await tester.tap(find.text('APK · org.example.app'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Run detection'));
    await tester.pumpAndSettle();
    final semantics = tester.ensureSemantics();
    try {
      final scopeFinder = find.bySemanticsLabel(
        RegExp(r'App: org\.example\.app'),
      );
      expect(scopeFinder, findsOneWidget);
      final scopeSemantics = tester.getSemantics(scopeFinder);
      expect(scopeSemantics.label, contains('App: org.example.app'));
      expect(
        scopeSemantics.label,
        contains('Artifact SHA-256: ${FakeApi.artifact.sha256}'),
      );
      expect(
        scopeSemantics.label,
        contains('Variant SHA-256: ${FakeApi.artifact.variantSha256}'),
      );
      expect(
        scopeSemantics.label,
        contains(
          'Selected APK members: bundle/base.apk, bundle/split_config.arm64_v8a.apk',
        ),
      );
      await tester.tap(find.text('Refuse'));
      await tester.pumpAndSettle();
      expect(api.consentCalls, 0);
      expect(api.createJobCalls, 0);
    } finally {
      semantics.dispose();
    }
  });

  testWidgets('shows server errors instead of reporting a successful job', (
    tester,
  ) async {
    final api = FakeApi()
      ..fail = true
      ..state = const SessionData(authenticated: true, role: 'operator');
    await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
    await tester.pumpAndSettle();
    await tester.tap(find.text('APK · org.example.app'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Run detection'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Approve once'));
    await tester.pumpAndSettle();
    await tester.pumpAndSettle();
    expect(find.byType(MaterialBanner), findsOneWidget);
    expect(find.text('job-local'), findsNothing);
  });
  testWidgets('source denial remains a visible authorization error', (
    tester,
  ) async {
    final api = FakeApi()..includeDecompile = true;
    await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Decompile'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Browse output'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('src/Main.java'));
    await tester.pumpAndSettle();
    expect(find.byType(MaterialBanner), findsOneWidget);
  });
  testWidgets(
    'accessible source and provenance stay isolated and bound after a late read',
    (tester) async {
      final staleResponse = Completer<FileContent>();
      const selectedFile = (
        id: WireId('file-2'),
        path: 'resources/strings.xml',
        sha256:
            '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        classification: 'Resource XML',
        size: 4096,
      );
      const sourceText =
          '<resources><string name="sample">A & B</string></resources>';
      final api = FakeApi()
        ..includeDecompile = true
        ..allowReadFile = true
        ..alternateFile = selectedFile
        ..state = const SessionData(
          authenticated: true,
          role: 'operator',
          sourceAccess: true,
        );
      api.fileResponses[const WireId('file-1')] = staleResponse.future;
      api.fileResponses[selectedFile.id] = Future.value((
        id: selectedFile.id,
        path: selectedFile.path,
        startLine: 17,
        text: sourceText,
        truncated: true,
      ));
      await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Decompile'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Browse output'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('resources/AndroidManifest.xml'));
      await tester.pump();
      expect(find.text('File ID: file-1'), findsOneWidget);
      expect(find.text('Loading source…'), findsOneWidget);
      await tester.ensureVisible(find.text(selectedFile.path));
      await tester.pumpAndSettle();
      await tester.tap(find.text(selectedFile.path));
      await tester.pumpAndSettle();
      staleResponse.complete((
        id: const WireId('file-1'),
        path: 'resources/AndroidManifest.xml',
        startLine: 1,
        text: '<manifest package="org.example.app">',
        truncated: false,
      ));
      await tester.pumpAndSettle();

      final semantics = tester.ensureSemantics();
      await tester.pumpAndSettle();
      try {
        final source = tester.getSemantics(find.bySemanticsLabel(sourceText));
        expect(source.label, sourceText);
        for (
          var parent = source.parent;
          parent != null;
          parent = parent.parent
        ) {
          expect(parent.label, isNot(contains(sourceText)));
        }
        expect(find.text('<manifest package="org.example.app">'), findsNothing);
        expect(find.bySemanticsLabel('Source provenance'), findsOneWidget);
        expect(find.bySemanticsLabel('Job ID: decompile-1'), findsOneWidget);
        expect(find.bySemanticsLabel('File ID: file-2'), findsOneWidget);
        expect(
          find.bySemanticsLabel('Path: resources/strings.xml'),
          findsOneWidget,
        );
        expect(
          find.bySemanticsLabel('SHA-256: ${selectedFile.sha256}'),
          findsOneWidget,
        );
        expect(find.bySemanticsLabel('Size: 4096 bytes'), findsOneWidget);
        expect(
          find.bySemanticsLabel('Classification: Resource XML'),
          findsOneWidget,
        );
        expect(find.bySemanticsLabel('First line: 17'), findsOneWidget);
        expect(
          find.bySemanticsLabel('Requested line limit: 200'),
          findsOneWidget,
        );
        expect(find.bySemanticsLabel('Truncated: true'), findsOneWidget);
      } finally {
        semantics.dispose();
      }
    },
  );
  testWidgets('shows an unavailable capabilities response as an error', (
    tester,
  ) async {
    final api = FakeApi()..failCapabilities = true;
    await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
    await tester.pumpAndSettle();
    expect(find.byType(MaterialBanner), findsOneWidget);
    await tester.tap(find.text('Simulate'));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<FilledButton>(
            find.byKey(const ValueKey('simulation-preflight')),
          )
          .onPressed,
      isNull,
    );
    expect(api.preflightCalls, 0);
  });
  testWidgets('does not submit installation when the pinned plan is broken', (
    tester,
  ) async {
    final api = FakeApi()
      ..brokenTool = true
      ..state = const SessionData(authenticated: true, role: 'operator');
    await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Toolchains'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey('tool-identifier')),
      'missing-tool',
    );
    expect(
      tester
          .widget<FilledButton>(find.byKey(const ValueKey('review-tool-plan')))
          .onPressed,
      isNotNull,
    );
    await tester.tap(find.text('Review installation plan'));
    await tester.pumpAndSettle();
    expect(api.toolPlanCalls, 1);
    expect(api.requestedToolPlan, 'missing-tool');
    expect(find.byType(MaterialBanner), findsOneWidget);
    final banner = tester.widget<MaterialBanner>(find.byType(MaterialBanner));
    expect(banner.content, isA<Text>());
    expect((banner.content as Text).data, isNotEmpty);
    expect(api.installCalls, 0);
  });
  testWidgets('refresh replaces stale job state with the service response', (
    tester,
  ) async {
    final api = FakeApi()..includeJob = true;
    await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Jobs'));
    await tester.pumpAndSettle();
    expect(find.text('simulate · running'), findsOneWidget);
    api.jobState = JobState.succeeded;
    await tester.tap(find.byTooltip('Refresh job'));
    await tester.pumpAndSettle();
    expect(find.text('simulate · succeeded'), findsOneWidget);
  });
  testWidgets('cancellation sends an explicit request for a running job', (
    tester,
  ) async {
    final api = FakeApi()..includeJob = true;
    await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Jobs'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Cancel job'));
    await tester.pumpAndSettle();
    expect(api.cancelCalls, 1);
    expect(find.text('simulate · restoring'), findsOneWidget);
  });
  testWidgets(
    'approval resumes the selected waiting job without creating another job',
    (tester) async {
      final api = FakeApi()
        ..includeJob = true
        ..jobOperation = Operation.detect
        ..jobState = JobState.waitingForConsent
        ..state = const SessionData(authenticated: true, role: 'operator');
      await tester.pumpWidget(MaterialApp(home: Workbench(api: api)));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Jobs'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('detect · waiting_for_consent'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Review and approve waiting job'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Approve once'));
      await tester.pumpAndSettle();
      expect(api.approvedJobId, const WireId('job-local'));
      expect(api.createJobCalls, 0);
      expect(api.consentCalls, 1);
      expect(find.text('detect · queued'), findsOneWidget);
      expect(find.text('Review and approve waiting job'), findsNothing);
    },
  );
}
