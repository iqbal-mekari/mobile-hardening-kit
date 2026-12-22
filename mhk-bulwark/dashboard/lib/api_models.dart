class ApiException implements Exception {
  const ApiException(this.status, this.code, this.message, {this.details});
  final int status;
  final String code;
  final String message;
  final Map<String, Object?>? details;
  @override
  String toString() => '$code: $message';
}

class APKMemberData {
  const APKMemberData({
    required this.path,
    required this.sha256,
    required this.splitId,
    required this.module,
    required this.abis,
    required this.minSdk,
    required this.targetSdk,
    required this.base,
  });
  factory APKMemberData.decode(Object? value) {
    final json = WireObject(value, 'candidate');
    final digest = json.nonempty('sha256');
    if (!_sha256Pattern.hasMatch(digest)) invalidResponse('candidate SHA-256');
    return APKMemberData(
      path: json.nonempty('path'),
      sha256: digest,
      splitId: json.text('split_id', optional: true),
      module: json.text('module', optional: true),
      abis: json.strings('abis'),
      minSdk: json.integer('min_sdk'),
      targetSdk: json.integer('target_sdk'),
      base: json.boolean('base'),
    );
  }
  final String path, sha256, splitId, module;
  final List<String> abis;
  final int minSdk, targetSdk;
  final bool base;
}

Never invalidResponse(String field) => throw ApiException(
  502,
  'invalid_response',
  'The service returned an invalid $field.',
);

final _wireIdPattern = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:_-]{0,127}$');
final _sha256Pattern = RegExp(r'^[0-9a-fA-F]{64}$');

class WireId {
  const WireId(this.value);
  final String value;
  @override
  String toString() => value;
  @override
  bool operator ==(Object other) => other is WireId && other.value == value;
  @override
  int get hashCode => value.hashCode;
}

enum Operation {
  detect,
  decompile,
  simulate,
  diff;

  String get wire => name;
}

enum JobState {
  queued('queued'),
  waitingForConsent('waiting_for_consent'),
  running('running'),
  succeeded('succeeded'),
  failed('failed'),
  cancelling('cancelling'),
  restoring('restoring'),
  cancelled('cancelled'),
  interrupted('interrupted');

  const JobState(this.wire);
  final String wire;
  bool get terminal => switch (this) {
    succeeded || failed || cancelled || interrupted => true,
    _ => false,
  };
}

enum Outcome {
  observed('observed'),
  notDetected('not_detected'),
  unsupported('unsupported'),
  notConfigured('not_configured'),
  unavailable('unavailable'),
  error('error');

  const Outcome(this.wire);
  final String wire;
}

enum InstallationState {
  queued('queued'),
  running('running'),
  cancelling('cancelling'),
  cancelled('cancelled'),
  succeeded('succeeded'),
  failed('failed'),
  interrupted('interrupted');

  const InstallationState(this.wire);
  final String wire;
  bool get isPending => this == queued || this == running || this == cancelling;
}

// Decoders traverse consumed fields once. Go nil slices are encoded as null;
// absent omitempty fields are distinct from malformed required fields.
class WireObject {
  WireObject(Object? value, [this.path = 'response'])
    : values = _stringKeyedMap(value, path);
  static Map<String, Object?> _stringKeyedMap(Object? value, String path) {
    if (value is! Map || value.keys.any((key) => key is! String)) {
      return invalidResponse(path);
    }
    return value.cast<String, Object?>();
  }

  final Map<String, Object?> values;
  final String path;
  String text(String key, {bool optional = false}) {
    final value = values[key];
    if (optional && value == null) return '';
    if (value is! String) invalidResponse('$path.$key');
    return value;
  }

  String nonempty(String key) {
    final value = text(key);
    if (value.isEmpty) invalidResponse('$path.$key');
    return value;
  }

  WireId id(String key) {
    final value = nonempty(key);
    if (!_wireIdPattern.hasMatch(value)) {
      invalidResponse('$path.$key');
    }
    return WireId(value);
  }

  WireId? optionalId(String key) =>
      values[key] == null || values[key] == '' ? null : id(key);
  bool boolean(String key, {bool optional = false}) {
    final value = values[key];
    if (optional && value == null) return false;
    if (value is! bool) invalidResponse('$path.$key');
    return value;
  }

  int integer(String key) {
    final value = values[key];
    if (value is! int || value < 0) invalidResponse('$path.$key');
    return value;
  }

  void schema(String expected) {
    if (text('schema') != expected) invalidResponse('$path.schema');
  }

  WireObject object(String key) => WireObject(values[key], '$path.$key');
  T choice<T>(String key, Iterable<T> choices, String Function(T) wire) {
    final value = text(key);
    for (final choice in choices) {
      if (wire(choice) == value) return choice;
    }
    return invalidResponse('$path.$key');
  }

  List<T> list<T>(
    String key,
    T Function(Object?) decode, {
    bool optional = false,
  }) {
    if (!values.containsKey(key) && !optional) invalidResponse('$path.$key');
    final value = values[key];
    if (value == null) return List<T>.unmodifiable(const <Never>[]);
    if (value is! List) invalidResponse('$path.$key');
    return List<T>.unmodifiable(value.map(decode));
  }

  List<String> strings(String key, {bool optional = true}) =>
      list(key, (value) {
        if (value is! String) invalidResponse('$path.$key');
        return value;
      }, optional: optional);
}

class SessionData {
  const SessionData({
    this.authenticated = false,
    this.role = '',
    this.sourceAccess = false,
    this.csrfToken = '',
  });
  factory SessionData.decode(Object? value) {
    final json = WireObject(value);
    final authenticated = json.boolean('authenticated');
    return SessionData(
      authenticated: authenticated,
      role: json.text('role', optional: !authenticated),
      sourceAccess: json.boolean('source_access', optional: !authenticated),
      csrfToken: json.text('csrf_token', optional: true),
    );
  }
  final bool authenticated;
  final String role, csrfToken;
  final bool sourceAccess;
  bool get operator => authenticated && role == 'operator';
}

typedef CapabilityData = ({
  String id,
  String status,
  String version,
  String expectedVersion,
  List<String> requiredHostPlatforms,
  String reason,
});
typedef DeviceData = ({
  WireId id,
  String platform,
  String label,
  bool connected,
});

class CapabilitiesData {
  const CapabilitiesData({
    this.capabilities = const [],
    this.devices = const [],
  });
  factory CapabilitiesData.decode(Object? value) {
    final json = WireObject(value);
    json.schema('bulwark/capabilities@1');
    return CapabilitiesData(
      capabilities: json.list('capabilities', (raw) {
        final item = WireObject(raw);
        return (
          id: item.nonempty('id'),
          status: item.nonempty('status'),
          version: item.text('version', optional: true),
          expectedVersion: item.text('expected_version', optional: true),
          requiredHostPlatforms: item.strings('required_host_platforms'),
          reason: item.text('reason', optional: true),
        );
      }),
      devices: json.list('devices', (raw) {
        final item = WireObject(raw);
        return (
          id: item.id('device_id'),
          platform: item.choice('platform', const [
            'android',
            'ios',
            'ios_simulator',
          ], (v) => v),
          label: item.text('label'),
          connected: item.boolean('connected'),
        );
      }),
    );
  }
  final List<CapabilityData> capabilities;
  final List<DeviceData> devices;
}

typedef SigningData = ({String identity, String sha256, String status});
typedef ArtifactIdentityData = ({
  WireId id,
  String sha256,
  String variantSha256,
  String appId,
  String platform,
  List<String> architectures,
  String version,
  String build,
  SigningData? signing,
});
ArtifactIdentityData decodeArtifactIdentity(Object? value) {
  final json = WireObject(value, 'artifact identity');
  final digest = json.nonempty('sha256');
  if (!_sha256Pattern.hasMatch(digest)) invalidResponse('artifact SHA-256');
  SigningData? signing;
  if (json.values['signing'] != null) {
    final item = json.object('signing');
    signing = (
      identity: item.text('identity', optional: true),
      sha256: item.text('sha256', optional: true),
      status: item.nonempty('status'),
    );
  }
  return (
    id: json.id('artifact_id'),
    sha256: digest,
    variantSha256: json.text('variant_sha256', optional: true),
    appId: json.text('app_id', optional: true),
    platform: json.choice('platform', const ['android', 'ios'], (v) => v),
    architectures: json.strings('architectures'),
    version: json.text('version', optional: true),
    build: json.text('build', optional: true),
    signing: signing,
  );
}

Map<String, Object?> artifactIdentityJson(ArtifactIdentityData item) => {
  if (item.variantSha256.isNotEmpty) 'variant_sha256': item.variantSha256,
  'artifact_id': item.id.value,
  'sha256': item.sha256,
  'platform': item.platform,
  if (item.appId.isNotEmpty) 'app_id': item.appId,
  if (item.architectures.isNotEmpty) 'architectures': item.architectures,
  if (item.version.isNotEmpty) 'version': item.version,
  if (item.build.isNotEmpty) 'build': item.build,
  if (item.signing case final signing?)
    'signing': {
      'status': signing.status,
      if (signing.identity.isNotEmpty) 'identity': signing.identity,
      if (signing.sha256.isNotEmpty) 'sha256': signing.sha256,
    },
};

class ArtifactData {
  const ArtifactData({
    required this.id,
    required this.kind,
    required this.appId,
    required this.sha256,
    required this.platform,
    this.signingIdentity = '',
    this.variantSha256 = '',
    this.selectedAPKs = const [],
  });
  factory ArtifactData.decode(Object? value) {
    final json = WireObject(value);
    json.schema('bulwark/artifact@1');
    final identity = decodeArtifactIdentity(json.values['identity']);
    return ArtifactData(
      id: identity.id,
      kind: json.nonempty('kind'),
      appId: identity.appId,
      sha256: identity.sha256,
      platform: identity.platform,
      signingIdentity: identity.signing?.identity ?? '',
      variantSha256: identity.variantSha256,
      selectedAPKs: json.strings('selected_apks'),
    );
  }
  final WireId id;
  final String kind, appId, sha256, platform, signingIdentity, variantSha256;
  final List<String> selectedAPKs;
}

class JobRequest {
  const JobRequest({
    required this.operation,
    required this.artifactId,
    this.compareArtifactId,
    this.compareConsentId,
    this.deviceId,
    this.scenarioId,
    this.consentId,
    this.backend = '',
    this.abi = '',
  });
  factory JobRequest.decode(Object? value) {
    final json = WireObject(value);
    final options = json.values['options'];
    final parsed = options == null ? null : WireObject(options);
    final operation = json.choice('operation', Operation.values, (v) => v.wire);
    final comparison = json.optionalId('compare_artifact_id');
    final device = json.optionalId('device_id');
    final scenario = json.optionalId('scenario_id');
    if (operation == Operation.diff && comparison == null) {
      invalidResponse('comparison artifact ID');
    }
    if (operation == Operation.simulate &&
        (device == null || scenario == null)) {
      invalidResponse('simulation target IDs');
    }
    return JobRequest(
      operation: operation,
      artifactId: json.id('artifact_id'),
      compareArtifactId: comparison,
      deviceId: device,
      scenarioId: scenario,
      consentId: json.optionalId('consent_id'),
      compareConsentId: json.optionalId('compare_consent_id'),
      backend: parsed?.text('backend', optional: true) ?? '',
      abi: parsed?.text('abi', optional: true) ?? '',
    );
  }
  final Operation operation;
  final WireId artifactId;
  final WireId? compareArtifactId,
      compareConsentId,
      deviceId,
      scenarioId,
      consentId;
  final String backend, abi;
  Map<String, Object?> toJson() => {
    'operation': operation.wire,
    'artifact_id': artifactId.value,
    if (compareArtifactId != null)
      'compare_artifact_id': compareArtifactId!.value,
    if (compareConsentId != null) 'compare_consent_id': compareConsentId!.value,
    if (deviceId != null) 'device_id': deviceId!.value,
    if (scenarioId != null) 'scenario_id': scenarioId!.value,
    if (consentId != null) 'consent_id': consentId!.value,
    if (backend.isNotEmpty || abi.isNotEmpty)
      'options': {
        if (backend.isNotEmpty) 'backend': backend,
        if (abi.isNotEmpty) 'abi': abi,
      },
  };
}

typedef JobResultData = ({
  Outcome outcome,
  String summary,
  String coverageStatus,
  List<String> coverage,
});
typedef ServiceError = ({String code, String message});
ServiceError decodeServiceError(Object? value) {
  final json = WireObject(value, 'error');
  return (code: json.nonempty('code'), message: json.nonempty('message'));
}

class JobData {
  const JobData({
    required this.id,
    required this.request,
    required this.state,
    this.message = '',
    this.result,
    this.error,
  });
  factory JobData.decode(Object? value) {
    final json = WireObject(value);
    json.schema('bulwark/job@1');
    final progress = json.values['progress'];
    final rawResult = json.values['result'];
    JobResultData? result;
    if (rawResult != null) {
      final item = WireObject(rawResult);
      result = (
        outcome: item.choice('outcome', Outcome.values, (v) => v.wire),
        summary: item.text('summary'),
        coverageStatus: item.text('coverage_status', optional: true),
        coverage: item.strings('coverage'),
      );
    }
    return JobData(
      id: json.id('job_id'),
      request: JobRequest.decode(json.values['request']),
      state: json.choice('state', JobState.values, (v) => v.wire),
      message: progress == null
          ? ''
          : WireObject(progress).text('message', optional: true),
      result: result,
      error: json.values['error'] == null
          ? null
          : decodeServiceError(json.values['error']),
    );
  }
  final WireId id;
  final JobRequest request;
  final JobState state;
  final String message;
  final JobResultData? result;
  final ServiceError? error;
}

typedef EvidenceData = ({
  String kind,
  String source,
  String detail,
  String location,
});
EvidenceData decodeEvidence(Object? value) {
  final json = WireObject(value);
  return (
    kind: json.nonempty('kind'),
    source: json.text('source', optional: true),
    detail: json.text('detail'),
    location: json.text('location', optional: true),
  );
}

typedef CheckData = ({
  String id,
  Outcome outcome,
  String reason,
  List<EvidenceData> evidence,
});
CheckData decodeCheck(Object? value) {
  final json = WireObject(value);
  return (
    id: json.nonempty('id'),
    outcome: json.choice('outcome', Outcome.values, (v) => v.wire),
    reason: json.text('reason'),
    evidence: json.list('evidence', decodeEvidence),
  );
}

class FindingData {
  const FindingData({
    required this.id,
    required this.checkId,
    required this.severity,
    required this.confidence,
    required this.title,
    required this.description,
    required this.evidence,
    this.fingerprint = '',
  });
  factory FindingData.decode(Object? value) {
    final json = WireObject(value);
    return FindingData(
      id: json.id('id'),
      checkId: json.nonempty('check_id'),
      severity: json.choice('severity', const [
        'info',
        'low',
        'medium',
        'high',
        'critical',
      ], (v) => v),
      confidence: json.choice('confidence', const [
        'low',
        'medium',
        'high',
      ], (v) => v),
      title: json.text('title'),
      description: json.text('description'),
      fingerprint: json.text('fingerprint'),
      evidence: json.list('evidence', decodeEvidence),
    );
  }
  final WireId id;
  final String checkId, severity, confidence, title, description, fingerprint;
  final List<EvidenceData> evidence;
}

class ReportData {
  const ReportData({
    required this.id,
    required this.artifact,
    required this.operation,
    required this.outcome,
    required this.checks,
    required this.findings,
    required this.limitations,
    required this.generatedAt,
  });
  factory ReportData.decode(Object? value) {
    final json = WireObject(value);
    json.schema('bulwark/report@1');
    return ReportData(
      id: json.id('report_id'),
      artifact: decodeArtifactIdentity(json.values['artifact']),
      operation: json.choice('operation', Operation.values, (v) => v.wire),
      outcome: json.choice('outcome', Outcome.values, (v) => v.wire),
      checks: json.list('checks', decodeCheck),
      findings: json.list('findings', FindingData.decode),
      limitations: json.strings('limitations', optional: false),
      generatedAt: json.nonempty('generated_at'),
    );
  }
  final WireId id;
  final ArtifactIdentityData artifact;
  final Operation operation;
  final Outcome outcome;
  final List<CheckData> checks;
  final List<FindingData> findings;
  final List<String> limitations;
  final String generatedAt;
  Map<String, Object?> toJson() => {
    'schema': 'bulwark/report@1',
    'report_id': id.value,
    'artifact': artifactIdentityJson(artifact),
    'operation': operation.wire,
    'outcome': outcome.wire,
    'checks': [
      for (final check in checks)
        {
          'id': check.id,
          'outcome': check.outcome.wire,
          'reason': check.reason,
          'evidence': [for (final item in check.evidence) evidenceJson(item)],
        },
    ],
    'findings': [
      for (final finding in findings)
        {
          'id': finding.id.value,
          'check_id': finding.checkId,
          'severity': finding.severity,
          'confidence': finding.confidence,
          'title': finding.title,
          'description': finding.description,
          'fingerprint': finding.fingerprint,
          'evidence': [for (final item in finding.evidence) evidenceJson(item)],
        },
    ],
    'limitations': limitations,
    'generated_at': generatedAt,
  };
}

Map<String, Object?> evidenceJson(EvidenceData item) => {
  'kind': item.kind,
  'detail': item.detail,
  if (item.source.isNotEmpty) 'source': item.source,
  if (item.location.isNotEmpty) 'location': item.location,
};
Object? freezeJson(Object? value, [int depth = 0]) {
  if (depth > 8) {
    invalidResponse('JSON depth');
  }
  if (value == null || value is bool || (value is num && value.isFinite)) {
    return value;
  }
  if (value is String && value.length <= 4096) {
    return value;
  }
  if (value is List && value.length <= 256) {
    return List<Object?>.unmodifiable(
      value.map((v) => freezeJson(v, depth + 1)),
    );
  }
  if (value is Map && value.length <= 64) {
    final object = WireObject._stringKeyedMap(value, 'JSON object');
    return Map<String, Object?>.unmodifiable(
      object.map((key, item) {
        if (key.length > 128) invalidResponse('JSON key');
        return MapEntry(key, freezeJson(item, depth + 1));
      }),
    );
  }
  return invalidResponse('JSON value');
}

typedef FileData = ({
  WireId id,
  String path,
  String sha256,
  String classification,
  int size,
});
FileData decodeFile(Object? value) {
  final json = WireObject(value);
  final sha256 = json.nonempty('sha256');
  if (!_sha256Pattern.hasMatch(sha256)) invalidResponse('file SHA-256');
  return (
    id: json.id('file_id'),
    path: json.nonempty('path'),
    sha256: sha256,
    classification: json.text('classification'),
    size: json.integer('size'),
  );
}

typedef FileContent = ({
  WireId id,
  String path,
  int startLine,
  String text,
  bool truncated,
});
FileContent decodeFileContent(Object? value) {
  final json = WireObject(value);
  return (
    id: json.id('file_id'),
    path: json.text('path'),
    startLine: json.integer('start_line'),
    text: json.text('text'),
    truncated: json.boolean('truncated'),
  );
}

typedef SearchMatch = ({WireId fileId, String path, int line, String text});

class SearchData {
  const SearchData(this.matches);
  factory SearchData.decode(Object? value) => SearchData(
    WireObject(value).list('items', (raw) {
      final item = WireObject(raw);
      return (
        fileId: item.id('file_id'),
        path: item.text('path'),
        line: item.integer('line'),
        text: item.text('text'),
      );
    }),
  );
  final List<SearchMatch> matches;
  @override
  String toString() => matches
      .map((item) => '${item.path}:${item.line}: ${item.text}')
      .join('\n');
}

typedef CatalogEntry = ({
  String id,
  String name,
  List<String> modes,
  List<String> prerequisites,
  List<String> limitations,
});
CatalogEntry decodeCatalogEntry(Object? value) {
  final json = WireObject(value);
  return (
    id: json.nonempty('id'),
    name: json.text('name'),
    modes: json.strings('modes', optional: false),
    prerequisites: json.strings('prerequisites', optional: false),
    limitations: json.strings('limitations', optional: false),
  );
}

typedef ScenarioData = ({
  WireId id,
  String name,
  String description,
  List<String> requiredCapabilities,
  List<String> actions,
  String restorationPlan,
});
ScenarioData decodeScenario(Object? value) {
  final json = WireObject(value);
  return (
    id: json.id('scenario_id'),
    name: json.nonempty('name'),
    description: json.text('description'),
    requiredCapabilities: json.strings(
      'required_capabilities',
      optional: false,
    ),
    actions: json.strings('actions', optional: false),
    restorationPlan: json.text('restoration_plan'),
  );
}

typedef ConsentTarget = ({
  String appId,
  String artifactSha256,
  String variantSha256,
  List<String> selectedAPKs,
  String signingIdentity,
  bool signerAcknowledged,
});
typedef PreflightCheck = ({
  String id,
  Outcome outcome,
  String reason,
  Object? evidence,
});

class PreflightData {
  const PreflightData({
    required this.ready,
    required this.checks,
    required this.target,
    required this.actions,
    required this.restorationPlan,
  });
  factory PreflightData.decode(Object? value) {
    final json = WireObject(value);
    final target = json.object('target');
    return PreflightData(
      ready: json.boolean('ready'),
      checks: json.list('checks', (raw) {
        final item = WireObject(raw);
        return (
          id: item.nonempty('id'),
          outcome: item.choice('outcome', Outcome.values, (v) => v.wire),
          reason: item.text('reason'),
          evidence: freezeJson(item.values['evidence']),
        );
      }),
      target: (
        appId: target.text('app_id'),
        artifactSha256: target.text('artifact_sha256'),
        variantSha256: target.text('variant_sha256', optional: true),
        selectedAPKs: target.strings('selected_apks'),
        signingIdentity: target.text('signing_identity', optional: true),
        signerAcknowledged: target.boolean(
          'signer_unavailable_acknowledged',
          optional: true,
        ),
      ),
      actions: json.strings('actions', optional: false),
      restorationPlan: json.text('restoration_plan'),
    );
  }
  final bool ready;
  final List<PreflightCheck> checks;
  final ConsentTarget target;
  final List<String> actions;
  final String restorationPlan;
}

class ConsentRequest {
  ConsentRequest({
    required this.appId,
    required this.artifactSha256,
    required this.signingIdentity,
    required this.signerAcknowledged,
    required List<String> actions,
    required this.expiresAt,
    this.variantSha256 = '',
    this.deviceId,
    this.jobId,
    this.compareConsentId,
  }) : actions = List.unmodifiable(actions);
  final String appId, artifactSha256, signingIdentity, variantSha256;
  final bool signerAcknowledged;
  final WireId? deviceId, jobId, compareConsentId;
  final List<String> actions;
  final DateTime expiresAt;
  Map<String, Object?> toJson() => {
    'app_id': appId,
    'artifact_sha256': artifactSha256,
    if (variantSha256.isNotEmpty) 'variant_sha256': variantSha256,
    'signing_identity': signingIdentity,
    'signer_unavailable_acknowledged': signerAcknowledged,
    if (deviceId != null) 'device_id': deviceId!.value,
    if (jobId != null) 'job_id': jobId!.value,
    if (compareConsentId != null) 'compare_consent_id': compareConsentId!.value,
    'actions': actions,
    'expires_at': expiresAt.toUtc().toIso8601String(),
    'uses_remaining': 1,
  };
}

typedef ConsentData = ({WireId id});
ConsentData decodeConsent(Object? value) =>
    (id: WireObject(value).id('consent_id'));

typedef SourceDependencyData = ({
  String name,
  String revision,
  String source,
  String sha256,
  String license,
  String licenseFile,
});
SourceDependencyData decodeSourceDependency(Object? value) {
  final json = WireObject(value);
  return (
    name: json.nonempty('name'),
    revision: json.text('revision'),
    source: json.text('source'),
    sha256: json.text('sha256'),
    license: json.text('license'),
    licenseFile: json.text('licenseFile'),
  );
}

class ToolPlanData {
  const ToolPlanData({
    required this.tool,
    required this.installable,
    this.version = '',
    this.revision = '',
    this.sourceUrl = '',
    this.sourceSha256 = '',
    this.license = '',
    this.destination = '',
    this.prerequisites = const [],
    this.limitations = const [],
    this.dependencies = const [],
    this.reason = '',
  });
  factory ToolPlanData.decode(Object? value) {
    final json = WireObject(value);
    return ToolPlanData(
      tool: json.nonempty('tool'),
      installable: json.boolean('installable'),
      version: json.text('version'),
      revision: json.text('revision'),
      sourceUrl: json.text('source_url'),
      sourceSha256: json.text('source_sha256'),
      license: json.text('license'),
      destination: json.text('destination'),
      prerequisites: json.strings('prerequisites', optional: false),
      limitations: json.strings('limitations', optional: false),
      dependencies: json.list(
        'dependencies',
        decodeSourceDependency,
        optional: true,
      ),
      reason: json.text('reason', optional: true),
    );
  }
  final String tool,
      version,
      revision,
      sourceUrl,
      sourceSha256,
      license,
      destination,
      reason;
  final bool installable;
  final List<String> prerequisites, limitations;
  final List<SourceDependencyData> dependencies;
}

class InstallationData {
  const InstallationData({required this.id, required this.state, this.error});
  factory InstallationData.decode(Object? value) {
    final json = WireObject(value);
    final error = json.values['error'];
    return InstallationData(
      id: json.id('installation_id'),
      state: json.choice('state', InstallationState.values, (v) => v.wire),
      error: error == null ? null : decodeServiceError(error),
    );
  }
  final WireId id;
  final InstallationState state;
  final ServiceError? error;
}

class DashboardData {
  const DashboardData({
    this.session = const SessionData(),
    this.capabilities = const CapabilitiesData(),
    this.artifacts = const [],
    this.jobs = const [],
    this.catalog = const [],
    this.scenarios = const [],
  });
  final SessionData session;
  final CapabilitiesData capabilities;
  final List<ArtifactData> artifacts;
  final List<JobData> jobs;
  final List<CatalogEntry> catalog;
  final List<ScenarioData> scenarios;
}

class JobViewData {
  const JobViewData({
    this.id,
    this.job,
    this.report,
    this.findings = const [],
    this.files = const [],
  });
  final WireId? id;
  final JobData? job;
  final ReportData? report;
  final List<FindingData> findings;
  final List<FileData> files;
}
