import 'dart:convert';

import 'api_models.dart';
import 'api_transport.dart';
import 'api_transport_stub.dart'
    if (dart.library.js_interop) 'api_transport_web.dart'
    as platform_transport;

export 'api_models.dart';

abstract interface class WorkbenchApi {
  Future<SessionData> session();
  Future<CapabilitiesData> capabilities();
  Future<List<ArtifactData>> artifacts();
  Future<ArtifactData> upload({List<String> selectedAPKs = const []});
  void releaseUpload();
  Future<JobData> createJob(JobRequest request);
  Future<List<JobData>> jobs();
  Future<JobData> job(WireId id);
  Future<JobData> cancel(WireId id);
  Future<ReportData> report(WireId id);
  Future<SearchData> searchFiles(WireId jobId, String query);
  Future<List<FindingData>> findings(WireId id);
  Future<List<FileData>> files(WireId id);
  Future<FileContent> readFile(WireId id, {int start = 0});
  Future<List<CatalogEntry>> catalog();
  Future<List<ScenarioData>> scenarios();
  Future<PreflightData> preflight(
    WireId artifactId,
    WireId deviceId,
    WireId scenarioId,
  );
  Future<ConsentData> consent(ConsentRequest request);
  Future<ToolPlanData> toolPlan(String name);
  Future<InstallationData> install(String tool);
  Future<InstallationData> installation(WireId id);
  Future<void> bootstrap(String secret);
  void eraseBootstrapFragment();
  void downloadReport(String filename, String content);
}

class BulwarkClient implements WorkbenchApi {
  BulwarkClient({DashboardTransport? transport})
    : _transport = transport ?? platform_transport.createTransport();
  final DashboardTransport _transport;
  String? _csrfToken;

  Map<String, Object?> _body(TransportResponse response) {
    if (response.status >= 400) {
      final error = decodeServiceError(response.body['error']);
      final rawError = response.body['error'];
      final details = rawError is Map && rawError['details'] is Map
          ? freezeJson(rawError['details']) as Map<String, Object?>
          : null;
      throw ApiException(
        response.status,
        error.code,
        error.message,
        details: details,
      );
    }
    return response.body;
  }

  Future<Map<String, Object?>> _request(
    String method,
    String path, {
    Object? body,
  }) async => _body(
    await _transport.request(
      method,
      path,
      body == null ? null : jsonEncode(body),
      _csrfToken,
    ),
  );

  Future<List<T>> _page<T>(String path, T Function(Object?) decode) async =>
      WireObject(await _request('GET', path)).list('items', decode);

  @override
  Future<void> bootstrap(String secret) async {
    _csrfToken = WireObject(await _transport.bootstrap(secret))
        .nonempty('csrf_token');
  }

  @override
  Future<SessionData> session() async {
    final value = SessionData.decode(await _request('GET', '/api/v1/session'));
    _csrfToken = value.csrfToken.isEmpty ? null : value.csrfToken;
    return value;
  }

  @override
  Future<CapabilitiesData> capabilities() async =>
      CapabilitiesData.decode(await _request('GET', '/api/v1/capabilities'));
  @override
  Future<List<ArtifactData>> artifacts() =>
      _page('/api/v1/artifacts', ArtifactData.decode);
  @override
  Future<ArtifactData> upload({List<String> selectedAPKs = const []}) async {
    final response = await _transport.upload(
      _csrfToken,
      selectedAPKs: selectedAPKs,
    );
    if (response.cancelled) {
      throw const ApiException(
        0,
        'no_file_selected',
        'Choose a file to continue.',
      );
    }
    return ArtifactData.decode(_body(response));
  }

  @override
  void releaseUpload() => _transport.releaseUpload();

  @override
  Future<JobData> createJob(JobRequest request) async => JobData.decode(
    await _request('POST', '/api/v1/jobs', body: request.toJson()),
  );
  @override
  Future<List<JobData>> jobs() => _page('/api/v1/jobs', JobData.decode);
  @override
  Future<JobData> job(WireId id) async => JobData.decode(
    await _request('GET', '/api/v1/jobs/${Uri.encodeComponent(id.value)}'),
  );
  @override
  Future<JobData> cancel(WireId id) async => JobData.decode(
    await _request(
      'POST',
      '/api/v1/jobs/${Uri.encodeComponent(id.value)}/cancel',
    ),
  );
  @override
  Future<ReportData> report(WireId id) async => ReportData.decode(
    await _request(
      'GET',
      '/api/v1/jobs/${Uri.encodeComponent(id.value)}/report',
    ),
  );
  @override
  Future<SearchData> searchFiles(WireId jobId, String query) async =>
      SearchData.decode(
        await _request(
          'POST',
          '/api/v1/files/search',
          body: {'job_id': jobId.value, 'query': query, 'limit': 100},
        ),
      );
  @override
  Future<List<FindingData>> findings(WireId id) => _page(
    '/api/v1/jobs/${Uri.encodeComponent(id.value)}/findings',
    FindingData.decode,
  );
  @override
  Future<List<FileData>> files(WireId id) => _page(
    '/api/v1/jobs/${Uri.encodeComponent(id.value)}/artifacts',
    decodeFile,
  );
  @override
  Future<FileContent> readFile(
    WireId id, {
    int start = 0,
  }) async => decodeFileContent(
    await _request(
      'GET',
      '/api/v1/files/${Uri.encodeComponent(id.value)}?start_line=$start&max_lines=200',
    ),
  );
  @override
  Future<List<CatalogEntry>> catalog() async =>
      WireObject(await _request('GET', '/api/v1/catalog'))
          .list('entries', decodeCatalogEntry);
  @override
  Future<List<ScenarioData>> scenarios() =>
      _page('/api/v1/scenarios', decodeScenario);
  @override
  Future<PreflightData> preflight(
    WireId artifactId,
    WireId deviceId,
    WireId scenarioId,
  ) async => PreflightData.decode(
    await _request(
      'POST',
      '/api/v1/lab/preflight',
      body: {
        'artifact_id': artifactId.value,
        'device_id': deviceId.value,
        'scenario_id': scenarioId.value,
      },
    ),
  );
  @override
  Future<ConsentData> consent(ConsentRequest request) async => decodeConsent(
    await _request('POST', '/api/v1/operator/consents', body: request.toJson()),
  );
  @override
  Future<ToolPlanData> toolPlan(String name) async => ToolPlanData.decode(
    await _request('GET', '/api/v1/tools/${Uri.encodeComponent(name)}/plan'),
  );
  @override
  Future<InstallationData> install(String tool) async =>
      InstallationData.decode(
        await _request(
          'POST',
          '/api/v1/operator/tools/install',
          body: {'tool': tool},
        ),
      );
  @override
  Future<InstallationData> installation(WireId id) async =>
      InstallationData.decode(
        await _request(
          'GET',
          '/api/v1/tool-installations/${Uri.encodeComponent(id.value)}',
        ),
      );
  @override
  void eraseBootstrapFragment() => _transport.eraseBootstrapFragment();
  @override
  void downloadReport(String filename, String content) =>
      _transport.downloadReport(filename, content);
}
