import 'package:flutter_test/flutter_test.dart';
import 'package:mhk_bulwark_dashboard/api_client.dart';
import 'package:mhk_bulwark_dashboard/api_transport.dart';

Map<String, Object?> jobWire({Object? state = 'running'}) => {
  'schema': 'bulwark/job@1',
  'job_id': 'job-1',
  'state': state,
  'request': {'operation': 'detect', 'artifact_id': 'artifact-1'},
};

Matcher get invalidResponseError => isA<ApiException>().having(
  (error) => error.code,
  'code',
  'invalid_response',
);

class ResponseTransport implements DashboardTransport {
  ResponseTransport(this.response);
  final TransportResponse response;
  @override
  Future<TransportResponse> request(
    String method,
    String path,
    String? jsonBody,
    String? csrfToken,
  ) async => response;
  @override
  Future<TransportResponse> upload(
    String? csrfToken, {
    List<String> selectedAPKs = const [],
  }) async => response;
  @override
  void releaseUpload() {}
  @override
  Future<Map<String, Object?>> bootstrap(String secret) async => response.body;
  @override
  void eraseBootstrapFragment() {}
  @override
  void downloadReport(String filename, String content) {}
}

void main() {
  test(
    'decodes iOS simulator as a device class distinct from artifact platform',
    () {
      final data = CapabilitiesData.decode({
        'schema': 'bulwark/capabilities@1',
        'capabilities': <Object?>[],
        'devices': [
          {
            'device_id': 'dev_0567b8412ed68708222c2fbeb806',
            'platform': 'ios_simulator',
            'label': 'iOS simulator',
            'connected': true,
          },
        ],
      });
      expect(data.devices.single.platform, 'ios_simulator');
      expect(data.devices.single.connected, isTrue);
    },
  );
  test('accepts valid dartified JS maps without relaxing key validation', () {
    final session = SessionData.decode(<Object?, Object?>{
      'authenticated': true,
      'role': 'operator',
      'csrf_token': 'safe-token',
      'source_access': true,
    });
    expect(session.operator, isTrue);
    expect(session.sourceAccess, isTrue);

    final capabilities = CapabilitiesData.decode(<Object?, Object?>{
      'schema': 'bulwark/capabilities@1',
      'capabilities': <Object?>[
        <Object?, Object?>{
          'id': 'analysis.static',
          'status': 'not_configured',
          'reason': 'not configured',
          'platforms': <Object?>['android'],
        },
      ],
      'devices': <Object?>[],
    });
    expect(capabilities.capabilities.single.status, 'not_configured');
    expect(
      () => SessionData.decode(<Object?, Object?>{
        'authenticated': true,
        'role': 'operator',
        'csrf_token': 'safe-token',
        'source_access': true,
        1: 'malformed key',
      }),
      throwsA(invalidResponseError),
    );
  });
  test('decoded APK selection cannot be mutated', () {
    final artifact = ArtifactData.decode({
      'schema': 'bulwark/artifact@1',
      'kind': 'apks',
      'selected_apks': ['bundle/base.apk', 'bundle/split.apk'],
      'identity': {
        'artifact_id': 'artifact-selected',
        'sha256': List.filled(64, 'a').join(),
        'variant_sha256': List.filled(64, 'b').join(),
        'app_id': 'com.example.app',
        'platform': 'android',
        'architectures': <String>[],
      },
    });
    expect(artifact.variantSha256, List.filled(64, 'b').join());
    expect(artifact.selectedAPKs, ['bundle/base.apk', 'bundle/split.apk']);
    expect(
      () => artifact.selectedAPKs.add('unselected.apk'),
      throwsUnsupportedError,
    );
  });
  test('decodes every authoritative job state without treating restoring as terminal', () {
    for (final state in JobState.values) {
      final job = JobData.decode(jobWire(state: state.wire));
      expect(job.state, state);
      expect(job.id, const WireId('job-1'));
      expect(job.request.operation, Operation.detect);
      expect(
        job.state.terminal,
        {
          JobState.succeeded,
          JobState.failed,
          JobState.cancelled,
          JobState.interrupted,
        }.contains(state),
      );
    }
  });

  test('unknown schemas and malformed states and IDs fail closed', () {
    for (final state in ['complete', '', null, 42]) {
      expect(
        () => JobData.decode(jobWire(state: state)),
        throwsA(invalidResponseError),
      );
    }
    expect(
      () => JobData.decode({...jobWire(), 'schema': 'bulwark/job@2'}),
      throwsA(invalidResponseError),
    );
    expect(
      () => JobData.decode({...jobWire(), 'job_id': ''}),
      throwsA(invalidResponseError),
    );
    expect(
      () => JobData.decode({
        ...jobWire(),
        'request': {'operation': 'execute', 'artifact_id': 'artifact-1'},
      }),
      throwsA(invalidResponseError),
    );
  });

  test('unknown result or check outcomes cannot become a clean result', () {
    expect(
      () => JobData.decode({
        ...jobWire(),
        'result': {'outcome': 'clean', 'summary': ''},
      }),
      throwsA(invalidResponseError),
    );
    expect(
      () => decodeCheck({
        'id': 'check-1',
        'outcome': null,
        'reason': '',
        'evidence': [],
      }),
      throwsA(invalidResponseError),
    );
    final job = JobData.decode({
      ...jobWire(),
      'result': {'outcome': 'unavailable', 'summary': 'Backend not installed'},
    });
    expect(job.result!.outcome, Outcome.unavailable);
  });

  test('valid Go nil pages stay immutable but malformed pages remain visible errors', () async {
    final client = BulwarkClient(
      transport: ResponseTransport(
        const TransportResponse(status: 200, body: {'items': null}),
      ),
    );
    final jobs = await client.jobs();
    expect(jobs, isEmpty);
    expect(() => jobs.add(JobData.decode(jobWire())), throwsUnsupportedError);
    for (final body in <Map<String, Object?>>[
      {},
      {'items': 'not a page'},
      {
        'items': [null],
      },
    ]) {
      final malformed = BulwarkClient(
        transport: ResponseTransport(
          TransportResponse(status: 200, body: body),
        ),
      );
      await expectLater(malformed.jobs(), throwsA(invalidResponseError));
    }
  });

  test('server authorization errors preserve their typed code and malformed errors do not fall back', () async {
    final denied = BulwarkClient(
      transport: ResponseTransport(
        const TransportResponse(
          status: 403,
          body: {
            'error': {
              'code': 'source_access_required',
              'message': 'Source access is restricted.',
            },
          },
        ),
      ),
    );
    await expectLater(
      denied.readFile(const WireId('file-1')),
      throwsA(
        isA<ApiException>()
            .having((error) => error.status, 'status', 403)
            .having((error) => error.code, 'code', 'source_access_required'),
      ),
    );
    final malformed = BulwarkClient(
      transport: ResponseTransport(
        const TransportResponse(
          status: 500,
          body: {
            'error': {'message': 'Failed'},
          },
        ),
      ),
    );
    await expectLater(malformed.jobs(), throwsA(invalidResponseError));
  });

  test('decodes captured lab preflight evidence with JS-shaped maps', () {
    final preflight = PreflightData.decode(<Object?, Object?>{
      'ready': true,
      'checks': <Object?>[
        <Object?, Object?>{
          'id': 'lab.prerequisites',
          'outcome': 'observed',
          'reason': 'lab prerequisites are satisfied',
          'evidence': <Object?>[
            <Object?, Object?>{
              'kind': 'prerequisite',
              'detail': 'scenario is approved',
            },
          ],
        },
      ],
      'target': <Object?, Object?>{
        'app_id': 'com.example.sample',
        'artifact_sha256': List.filled(64, 'a').join(),
        'signing_identity': 'opaque-signing-identity',
        'signer_unavailable_acknowledged': false,
      },
      'actions': <Object?>['snapshot', 'report'],
      'restoration_plan': 'Remove only job-created resources.',
    });
    expect(preflight.ready, isTrue);
    expect(preflight.checks.single.outcome, Outcome.observed);
    expect(preflight.target.appId, 'com.example.sample');
    expect(preflight.actions, ['snapshot', 'report']);
  });
  test('freezes JS-shaped JSON objects and rejects non-string keys', () {
    final nested = <Object?, Object?>{'value': 'original'};
    final source = <Object?, Object?>{'nested': nested};
    final frozen = freezeJson(source) as Map<String, Object?>;
    nested['value'] = 'mutated';
    expect((frozen['nested'] as Map)['value'], 'original');
    expect(
      () => (frozen['nested'] as Map)['extra'] = true,
      throwsUnsupportedError,
    );
    expect(
      () => freezeJson(<Object?, Object?>{1: 'invalid'}),
      throwsA(invalidResponseError),
    );
  });
  test('decoded check evidence and preflight metadata are detached immutable values', () {
    final evidence = <String, Object?>{
      'kind': 'manifest',
      'detail': 'Observed permission',
    };
    final check = decodeCheck({
      'id': 'check-1',
      'outcome': 'observed',
      'reason': 'Present',
      'evidence': [evidence],
    });
    evidence['detail'] = 'Changed after decoding';
    expect(check.evidence.single.detail, 'Observed permission');
    expect(() => check.evidence.clear(), throwsUnsupportedError);

    final nested = <Object?>['probe'];
    final preflight = PreflightData.decode({
      'ready': false,
      'checks': [
        {
          'id': 'device',
          'outcome': 'unavailable',
          'reason': 'Disconnected',
          'evidence': {'methods': nested},
        },
      ],
      'target': {
        'app_id': 'org.example.app',
        'artifact_sha256': List.filled(64, 'a').join(),
      },
      'actions': ['simulate:snapshot'],
      'restoration_plan': 'No changes',
    });
    nested.add('later');
    final metadata = preflight.checks.single.evidence as Map<String, Object?>;
    expect(metadata['methods'], ['probe']);
    expect(() => (metadata['methods'] as List).clear(), throwsUnsupportedError);
    expect(() => metadata['extra'] = true, throwsUnsupportedError);
    expect(() => preflight.actions.clear(), throwsUnsupportedError);
    expect(
      () => freezeJson({'oversized': List.filled(257, 0)}),
      throwsA(invalidResponseError),
    );
  });

  test('report decoding retains typed artifact identity and finding fingerprints for export', () {
    final architectures = <String>['arm64'];
    final report = ReportData.decode({
      'schema': 'bulwark/report@1',
      'report_id': 'report-1',
      'artifact': {
        'artifact_id': 'artifact-1',
        'sha256': List.filled(64, 'a').join(),
        'app_id': 'org.example.app',
        'platform': 'android',
        'architectures': architectures,
      },
      'operation': 'detect',
      'outcome': 'observed',
      'checks': [],
      // Newer services add this field; the dashboard does not consume it.
      'protections': [
        {'id': 'android.protection.keystore', 'state': 'present'},
      ],
      'findings': [
        {
          'id': 'finding-1',
          'check_id': 'manifest.debuggable',
          'severity': 'low',
          'confidence': 'high',
          'title': 'Debuggable build',
          'description': 'Manifest declares debugging.',
          'fingerprint': 'stable-fingerprint',
          'evidence': [
            {'kind': 'manifest', 'detail': 'android:debuggable=true'},
          ],
        },
      ],
      'limitations': [],
      'generated_at': '2026-11-06T00:00:00Z',
    });
    architectures.clear();
    expect(report.artifact.id, const WireId('artifact-1'));
    expect(report.artifact.architectures, ['arm64']);
    expect(() => report.artifact.architectures.clear(), throwsUnsupportedError);
    expect(report.findings.single.fingerprint, 'stable-fingerprint');
    final exported = report.toJson()['findings'] as List;
    expect((exported.single as Map)['fingerprint'], 'stable-fingerprint');
  });

  test('decodes real scenario identifiers containing underscores', () {
    final scenario = decodeScenario({
      'scenario_id': 'alternate_signed_fixture',
      'name': 'Alternate-signed owned fixture',
      'platforms': ['android'],
      'required_capabilities': ['reviewed_fixture', 'expected_signer'],
      'actions': ['install', 'observe', 'restore'],
      'description': 'Verify the configured signer.',
      'restoration_plan': 'Restore the original owned app state.',
    });

    expect(scenario.id, const WireId('alternate_signed_fixture'));
    expect(scenario.requiredCapabilities, [
      'reviewed_fixture',
      'expected_signer',
    ]);
    expect(scenario.actions, ['install', 'observe', 'restore']);
  });

  test('required capability schema and installation states reject unknown responses', () {
    expect(
      () => CapabilitiesData.decode({'capabilities': [], 'devices': []}),
      throwsA(invalidResponseError),
    );
    expect(
      () => InstallationData.decode({
        'installation_id': 'install-1',
        'state': 'unknown',
      }),
      throwsA(invalidResponseError),
    );
    expect(
      () => InstallationData.decode({'installation_id': '', 'state': 'queued'}),
      throwsA(invalidResponseError),
    );
    expect(
      InstallationData.decode({
        'installation_id': 'install-1',
        'state': 'running',
      }).state.isPending,
      isTrue,
    );
    final failed = InstallationData.decode({
      'installation_id': 'install-1',
      'state': 'failed',
      'error': {
        'code': 'source_digest_mismatch',
        'message': 'Pinned source did not match.',
      },
    });
    expect(failed.error!.code, 'source_digest_mismatch');
    expect(failed.state.isPending, isFalse);
    expect(
      () => InstallationData.decode({
        'installation_id': 'install-1',
        'state': 'failed',
        'error': 'raw failure',
      }),
      throwsA(invalidResponseError),
    );
  });
}
