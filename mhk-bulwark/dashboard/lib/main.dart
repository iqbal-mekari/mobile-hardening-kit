import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';

import 'api_client.dart';

void main() => runApp(const BulwarkApp());

class BulwarkApp extends StatelessWidget {
  const BulwarkApp({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
    theme: ThemeData(
      colorScheme: ColorScheme.fromSeed(
        seedColor: const Color(0xff1769aa),
        brightness: Brightness.light,
      ),
      useMaterial3: true,
      fontFamily: 'RobotoCondensed',
    ),
    darkTheme: ThemeData(
      colorScheme: ColorScheme.fromSeed(
        seedColor: const Color(0xff67b5f5),
        brightness: Brightness.dark,
      ),
      useMaterial3: true,
      fontFamily: 'RobotoCondensed',
    ),
    home: const Workbench(),
  );
}

typedef SourceSelection = ({
  WireId jobId,
  FileData file,
  FileContent? content,
  bool loading,
});

class Workbench extends StatefulWidget {
  const Workbench({super.key, this.api});
  final WorkbenchApi? api;
  @override
  State<Workbench> createState() => _WorkbenchState();
}

class _WorkbenchState extends State<Workbench> {
  late final WorkbenchApi api = widget.api ?? BulwarkClient();
  final TextEditingController search = TextEditingController();
  final TextEditingController backendInput = TextEditingController();
  final TextEditingController abiInput = TextEditingController();
  final TextEditingController findingFilter = TextEditingController();
  final TextEditingController toolNameInput = TextEditingController();
  String? selectedSeverity = 'All';
  int section = 0;
  bool busy = false;
  String? error;
  DashboardData data = const DashboardData();
  SessionData get session => data.session;
  CapabilitiesData get capabilities => data.capabilities;
  List<ArtifactData> get artifacts => data.artifacts;
  List<JobData> get jobs => data.jobs;
  List<ScenarioData> get scenarios => data.scenarios;
  ArtifactData? selectedArtifact;
  PreflightData? preflight;
  WireId? selectedDevice, selectedScenario, selectedComparison;
  SourceSelection? sourceSelection;
  JobViewData jobView = const JobViewData();
  WireId? get selectedJob => jobView.id;
  JobData? get selectedJobData => jobView.job;
  ReportData? get report => jobView.report;
  List<FindingData> get findings => jobView.findings;
  List<FileData> get files => jobView.files;
  static const labels = [
    'Detect',
    'Simulate',
    'Decompile',
    'Jobs',
    'Toolchains',
  ];
  List<CatalogEntry> get catalogEntries => data.catalog;
  WireId? activeInstallationId;
  InstallationData? installationStatus;
  Timer? pollTimer;
  int _refreshGeneration = 0;
  bool _backgroundRefreshInProgress = false;
  int _fileListGeneration = 0;
  int _sourceReadGeneration = 0;

  @override
  void initState() {
    super.initState();
    _consumeBootstrap();
    pollTimer = Timer.periodic(const Duration(seconds: 3), (_) {
      if (!busy &&
          !_backgroundRefreshInProgress &&
          jobs.any((job) => !job.state.terminal)) {
        _refresh(background: true);
      }
    });
  }

  Future<void> _consumeBootstrap() async {
    final fragment = Uri.base.fragment;
    final secret = fragment.startsWith('bootstrap=')
        ? Uri.decodeComponent(fragment.substring('bootstrap='.length))
        : fragment;
    if (fragment.isEmpty) {
      await _refresh();
      return;
    }
    if (secret.isNotEmpty) {
      try {
        await api.bootstrap(secret);
        if (mounted) {
          await _refresh();
        }
      } catch (e) {
        if (mounted) {
          setState(() => error = '$e');
        }
      }
    }
    api.eraseBootstrapFragment();
  }

  Future<void> _refresh({bool background = false}) async {
    if (background && _backgroundRefreshInProgress) return;
    if (background) _backgroundRefreshInProgress = true;
    final generation = ++_refreshGeneration;
    if (!background) {
      setState(() {
        busy = true;
        error = null;
      });
    }
    try {
      final values = await Future.wait<Object>([
        api.session(),
        api.capabilities(),
        api.artifacts(),
        api.jobs(),
        api.catalog(),
        api.scenarios(),
      ]);
      if (!mounted || generation != _refreshGeneration) {
        return;
      }
      setState(() {
        data = DashboardData(
          session: values[0] as SessionData,
          capabilities: values[1] as CapabilitiesData,
          artifacts: values[2] as List<ArtifactData>,
          jobs: values[3] as List<JobData>,
          catalog: values[4] as List<CatalogEntry>,
          scenarios: values[5] as List<ScenarioData>,
        );
        for (final job in data.jobs) {
          if (job.id == jobView.id) {
            jobView = JobViewData(
              id: job.id,
              job: job,
              report: jobView.report,
              findings: jobView.findings,
              files: jobView.files,
            );
            break;
          }
        }
      });
    } on ApiException catch (e) {
      if (mounted && generation == _refreshGeneration) {
        setState(() => error = '${e.code}: ${e.message}');
      }
    } catch (e) {
      if (mounted && generation == _refreshGeneration) {
        setState(() => error = 'Could not reach the local service: $e');
      }
    } finally {
      if (background) _backgroundRefreshInProgress = false;
      if (!background && mounted && generation == _refreshGeneration) {
        setState(() => busy = false);
      }
    }
  }

  Future<void> _act(Future<Object?> Function() action, String success) async {
    setState(() {
      busy = true;
      error = null;
    });
    try {
      await action();
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(success)));
        await _refresh();
      }
    } catch (e) {
      if (mounted) {
        setState(() => error = _errorText(e));
      }
    } finally {
      if (mounted) {
        setState(() => busy = false);
      }
    }
  }

  String _errorText(Object error) =>
      error is ApiException ? '${error.code}: ${error.message}' : '$error';

  @override
  Widget build(BuildContext context) {
    final compact = MediaQuery.sizeOf(context).width < 760;
    return Scaffold(
      appBar: AppBar(
        title: const Text('Bulwark'),
        actions: [
          IconButton(
            tooltip: 'Refresh authoritative service state',
            onPressed: busy ? null : _refresh,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: Row(
        children: [
          if (!compact)
            NavigationRail(
              selectedIndex: section,
              labelType: NavigationRailLabelType.all,
              onDestinationSelected: (v) => setState(() => section = v),
              destinations: const [
                NavigationRailDestination(
                  icon: Icon(Icons.rule),
                  label: Text('Detect'),
                ),
                NavigationRailDestination(
                  icon: Icon(Icons.phone_android),
                  label: Text('Simulate'),
                ),
                NavigationRailDestination(
                  icon: Icon(Icons.account_tree),
                  label: Text('Decompile'),
                ),
                NavigationRailDestination(
                  icon: Icon(Icons.work_history),
                  label: Text('Jobs'),
                ),
                NavigationRailDestination(
                  icon: Icon(Icons.build_circle),
                  label: Text('Toolchains'),
                ),
              ],
            ),
          Expanded(
            child: Column(
              children: [
                if (error != null)
                  MaterialBanner(
                    content: Text(error!),
                    leading: const Icon(Icons.error_outline),
                    actions: [
                      TextButton(
                        onPressed: _refresh,
                        child: const Text('Retry'),
                      ),
                    ],
                  ),
                Expanded(child: SafeArea(child: _screen(context))),
              ],
            ),
          ),
        ],
      ),
      bottomNavigationBar: compact
          ? NavigationBar(
              selectedIndex: section,
              onDestinationSelected: (v) => setState(() => section = v),
              destinations: [
                for (final label in labels)
                  NavigationDestination(icon: Icon(_icon(label)), label: label),
              ],
            )
          : null,
    );
  }

  IconData _icon(String label) => switch (label) {
    'Detect' => Icons.rule,
    'Simulate' => Icons.phone_android,
    'Decompile' => Icons.account_tree,
    'Jobs' => Icons.work_history,
    _ => Icons.build_circle,
  };
  Widget _screen(BuildContext context) => ListView(
    padding: const EdgeInsets.all(24),
    children: [
      Text(labels[section], style: Theme.of(context).textTheme.headlineMedium),
      const SizedBox(height: 8),
      Text(
        'Service: ${session.authenticated ? '${session.role} session' : 'Not authenticated'} · Source access: ${session.sourceAccess ? 'enabled' : 'restricted'}',
      ),
      const SizedBox(height: 20),
      switch (section) {
        0 => _detect(),
        1 => _simulate(),
        2 => _decompile(),
        3 => _jobs(),
        _ => _toolchains(),
      },
    ],
  );

  Widget _readOnlyText(String text) => Semantics(
    container: true,
    explicitChildNodes: true,
    child: SelectionArea(child: Text(text)),
  );
  Future<void> _importArtifact() async {
    setState(() {
      busy = true;
      error = null;
    });
    api.releaseUpload();
    try {
      ArtifactData imported;
      try {
        imported = await api.upload();
      } on ApiException catch (uploadError) {
        if (uploadError.code != 'apk_selection_required') {
          if (mounted && uploadError.code != 'no_file_selected') {
            setState(() => error = '$uploadError');
          }
          return;
        }
        final candidates = WireObject(
          uploadError.details,
          'error.details',
        ).list('candidates', APKMemberData.decode);
        final selection = await _selectAPKMembers(candidates);
        if (selection == null) {
          api.releaseUpload();
          return;
        }
        imported = await api.upload(selectedAPKs: selection);
      }
      if (mounted) {
        setState(() => selectedArtifact = imported);
        ScaffoldMessenger.of(context)
            .showSnackBar(const SnackBar(content: Text('Artifact imported')));
        await _refresh();
      }
    } catch (uploadError) {
      api.releaseUpload();
      if (mounted) setState(() => error = '$uploadError');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<List<String>?> _selectAPKMembers(List<APKMemberData> candidates) =>
      showDialog<List<String>>(
        context: context,
        barrierDismissible: false,
        builder: (context) => _APKSelectionDialog(candidates: candidates),
      );

  Widget _detect() => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Wrap(
        spacing: 12,
        runSpacing: 12,
        children: [
          FilledButton.icon(
            key: const ValueKey('import-artifact'),
            onPressed:
                busy || !session.authenticated || session.role != 'operator'
                ? null
                : _importArtifact,
            icon: const Icon(Icons.upload_file),
            label: const Text('Import artifact'),
          ),
          OutlinedButton.icon(
            onPressed: busy ? null : _refresh,
            icon: const Icon(Icons.sync),
            label: const Text('Refresh artifacts'),
          ),
        ],
      ),
      const SizedBox(height: 16),
      const Text('Imported files'),
      if (artifacts.isEmpty)
        const ListTile(
          title: Text('No artifacts imported'),
          subtitle: Text(
            'Import an APK, AAB, IPA or supported app bundle to begin.',
          ),
        ),
      for (final artifact in artifacts)
        ListTile(
          onTap: () => setState(() => selectedArtifact = artifact),
          leading: const Icon(Icons.inventory_2_outlined),
          title: Text(
            '${artifact.kind} · ${artifact.appId.isEmpty ? 'Unknown app' : artifact.appId}',
          ),
          subtitle: Text('SHA-256 ${artifact.sha256}'),
          trailing: Icon(
            selectedArtifact == artifact
                ? Icons.radio_button_checked
                : Icons.radio_button_off,
          ),
        ),
      DropdownButtonFormField<WireId>(
        initialValue: selectedComparison,
        decoration: const InputDecoration(
          labelText: 'Comparison artifact (optional)',
        ),
        items: [
          for (final item in artifacts)
            if (item.id != selectedArtifact?.id)
              DropdownMenuItem(
                value: item.id,
                child: Text('${item.kind} · ${item.id}'),
              ),
        ],
        onChanged: (value) => setState(() => selectedComparison = value),
      ),
      Wrap(
        spacing: 12,
        runSpacing: 12,
        children: [
          FilledButton(
            onPressed: busy || selectedArtifact == null
                ? null
                : () => _startJob(Operation.detect),
            child: const Text('Run detection'),
          ),
          OutlinedButton(
            onPressed: busy || selectedArtifact == null
                ? null
                : () => _startJob(Operation.decompile),
            child: const Text('Analyze for decompilation'),
          ),
          OutlinedButton(
            onPressed:
                busy || selectedArtifact == null || selectedComparison == null
                ? null
                : () => _startJob(Operation.diff),
            child: const Text('Compare builds'),
          ),
        ],
      ),
      if (selectedJob != null) ..._reportWidgets(),
      if (capabilities.capabilities.isNotEmpty)
        const Padding(
          padding: EdgeInsets.only(top: 20),
          child: Text('Available analysis capabilities'),
        ),
      for (final item in capabilities.capabilities)
        ListTile(
          dense: true,
          title: Text(item.id),
          subtitle: Text(
            '${item.status} · ${item.reason.isEmpty ? item.version : item.reason}',
          ),
        ),
      for (final entry in catalogEntries)
        ExpansionTile(
          title: Text(entry.name),
          subtitle: Text('${entry.id} · ${entry.modes.join(', ')}'),
          children: [
            for (final requirement in entry.prerequisites)
              ListTile(dense: true, title: Text('Prerequisite: $requirement')),
            for (final limitation in entry.limitations)
              ListTile(dense: true, title: Text('Limitation: $limitation')),
          ],
        ),
    ],
  );

  Widget _simulate() => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      const Text(
        'Simulation changes an explicitly selected owned device and requires a separate operator-issued consent for this artifact, device and scenario.',
      ),
      if (selectedArtifact?.id == null)
        TextButton(
          onPressed: () => setState(() => section = 0),
          child: const Text('Select an imported artifact in Detect'),
        ),
      DropdownButtonFormField<WireId>(
        initialValue: selectedDevice,
        decoration: const InputDecoration(labelText: 'Connected device'),
        items: [
          for (final device in capabilities.devices.where((d) => d.connected))
            DropdownMenuItem(
              value: device.id,
              child: Text('${device.label} · ${device.platform}'),
            ),
        ],
        onChanged: busy
            ? null
            : (value) => setState(() {
                selectedDevice = value;
                preflight = null;
              }),
      ),
      DropdownButtonFormField<WireId>(
        initialValue: selectedScenario,
        decoration: const InputDecoration(labelText: 'Lab scenario'),
        items: [
          for (final scenario in scenarios)
            DropdownMenuItem(value: scenario.id, child: Text(scenario.name)),
        ],
        onChanged: busy
            ? null
            : (value) => setState(() {
                selectedScenario = value;
                preflight = null;
              }),
      ),
      for (final scenario in scenarios)
        ListTile(
          title: Text(scenario.name),
          subtitle: Text(
            '${scenario.description}\nRequired capabilities: ${scenario.requiredCapabilities.join(', ')}\nActions: ${scenario.actions.join(', ')}\nRestoration: ${scenario.restorationPlan}',
          ),
        ),
      FilledButton(
        key: const ValueKey('simulation-preflight'),
        onPressed:
            busy ||
                selectedArtifact?.id == null ||
                selectedDevice == null ||
                selectedScenario == null
            ? null
            : _runPreflight,
        child: const Text('Check device and scenario'),
      ),
      if (preflight != null) ...[
        ListTile(
          title: Text(
            'Preflight: ${preflight!.ready ? 'Ready for scoped consent' : 'Not ready'}',
          ),
          subtitle: Text(preflight!.restorationPlan),
        ),
        for (final check in preflight!.checks)
          ListTile(
            title: Text('${check.id} · ${check.outcome.wire}'),
            subtitle: Text(check.reason),
          ),
        FilledButton(
          onPressed:
              busy ||
                  !preflight!.ready ||
                  !session.authenticated ||
                  session.role != 'operator'
              ? null
              : _consentAndRun,
          child: const Text('Review and approve this simulation'),
        ),
      ],
      OutlinedButton.icon(
        onPressed: busy ? null : _refresh,
        icon: const Icon(Icons.sync),
        label: const Text('Refresh device and capability state'),
      ),
    ],
  );
  Future<void> _runPreflight() async {
    final artifactId = selectedArtifact?.id;
    if (artifactId == null ||
        selectedDevice == null ||
        selectedScenario == null) {
      return;
    }
    try {
      final value = await api.preflight(
        artifactId,
        selectedDevice!,
        selectedScenario!,
      );
      if (mounted) {
        setState(() => preflight = value);
      }
    } catch (e) {
      if (mounted) {
        setState(() => error = _errorText(e));
      }
    }
  }

  Future<void> _consentAndRun({
    JobData? waitingJob,
    PreflightData? checkedPreflight,
  }) async {
    final checked = checkedPreflight ?? preflight;
    final target = checked?.target;
    final artifactId = waitingJob?.request.artifactId ?? selectedArtifact?.id;
    final deviceId = waitingJob == null
        ? selectedDevice
        : waitingJob.request.deviceId;
    final scenarioId = waitingJob == null
        ? selectedScenario
        : waitingJob.request.scenarioId;
    if (target == null ||
        checked == null ||
        !checked.ready ||
        artifactId == null ||
        deviceId == null ||
        scenarioId == null) {
      return;
    }
    final missingSigner = target.signingIdentity.isEmpty;
    var signerAcknowledged = target.signerAcknowledged;
    final expiresAt = DateTime.now().toUtc().add(const Duration(minutes: 10));
    final scope =
        'App: ${target.appId}\nArtifact SHA-256: ${target.artifactSha256}\nVariant SHA-256: ${target.variantSha256.isEmpty ? 'not applicable' : target.variantSha256}\nSelected APK members: ${target.selectedAPKs.isEmpty ? 'none' : target.selectedAPKs.join(', ')}\nSigning identity: ${missingSigner ? 'unavailable' : target.signingIdentity}\nDevice: $deviceId\nScenario: $scenarioId\nActions: ${checked.actions}\nRestoration: ${checked.restorationPlan}\nApproval expires at: ${expiresAt.toIso8601String()}';
    final approved = await showDialog<bool>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, updateDialog) => AlertDialog(
          title: const Text('Approve scoped simulation?'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                _readOnlyText(scope),
                if (missingSigner)
                  CheckboxListTile(
                    value: signerAcknowledged,
                    onChanged: (value) =>
                        updateDialog(() => signerAcknowledged = value == true),
                    title: const Text(
                      'I acknowledge that the signing identity is unavailable.',
                    ),
                  ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Refuse'),
            ),
            FilledButton(
              onPressed: missingSigner && !signerAcknowledged
                  ? null
                  : () => Navigator.pop(context, true),
              child: const Text('Approve once'),
            ),
          ],
        ),
      ),
    );
    if (approved != true || !mounted) {
      return;
    }
    await _act(
      () async {
        final consent = await api.consent(
          ConsentRequest(
            appId: target.appId,
            artifactSha256: target.artifactSha256,
            variantSha256: target.variantSha256,
            signingIdentity: target.signingIdentity,
            signerAcknowledged: signerAcknowledged,
            deviceId: deviceId,
            actions: ['simulate:$scenarioId'],
            expiresAt: expiresAt,
            jobId: waitingJob?.id,
          ),
        );
        if (waitingJob != null) {
          return consent;
        }
        final job = await api.createJob(
          JobRequest(
            operation: Operation.simulate,
            artifactId: artifactId,
            deviceId: deviceId,
            scenarioId: scenarioId,
            consentId: consent.id,
          ),
        );
        if (mounted) {
          setState(() => jobView = JobViewData(id: job.id, job: job));
        }
        return job;
      },
      waitingJob == null
          ? 'Simulation job submitted'
          : 'Simulation approval submitted',
    );
  }

  Widget _decompile() => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      const Text(
        'Choose a job with indexed output to inspect bounded files. Failed jobs may retain partial outputs, but are not successful analyses. Reconstructed Java, Flutter AOT evidence and native disassembly are distinct and may be unavailable.',
      ),
      const SizedBox(height: 12),
      for (final job in jobs)
        if (job.request.operation == Operation.decompile)
          ListTile(
            title: Text('Job ${job.id} · ${job.state.wire}'),
            trailing: FilledButton.tonal(
              onPressed: () => _loadFiles(job.id),
              child: const Text('Browse output'),
            ),
          ),
      if (selectedArtifact != null)
        FilledButton(
          onPressed: busy ? null : () => _startJob(Operation.decompile),
          child: const Text('Start decompile analysis'),
        ),
      TextField(
        controller: backendInput,
        decoration: const InputDecoration(
          labelText: 'Backend (optional; validated by the service)',
        ),
      ),
      TextField(
        controller: abiInput,
        decoration: const InputDecoration(
          labelText: 'ABI / architecture (optional; supported values come from the imported artifact)',
        ),
      ),
      TextField(
        controller: search,
        decoration: InputDecoration(
          labelText: 'Literal search in selected job',
          suffixIcon: IconButton(
            icon: const Icon(Icons.search),
            onPressed: selectedJob == null || search.text.trim().isEmpty
                ? null
                : _searchFiles,
          ),
        ),
      ),
      for (final item in files)
        ListTile(
          title: Text(item.path),
          subtitle: Text('${item.classification} · ${item.size} bytes'),
          onTap: () => _readFile(item),
        ),
      _readOnlyText(searchResult),
      _sourcePanel(),
    ],
  );
  Widget _sourcePanel() {
    final source = sourceSelection;
    if (source == null) return const SizedBox.shrink();
    final content = source.content;
    final missingContentLabel = source.loading ? 'loading' : 'unavailable';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Semantics(
          container: true,
          explicitChildNodes: true,
          label: 'Source provenance',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const ExcludeSemantics(child: Text('Source provenance')),
              Text('Job ID: ${source.jobId.value}'),
              Text('File ID: ${source.file.id.value}'),
              Text('Path: ${source.file.path}'),
              Text('SHA-256: ${source.file.sha256}'),
              Text('Size: ${source.file.size} bytes'),
              Text('Classification: ${source.file.classification}'),
              Text('First line: ${content?.startLine ?? missingContentLabel}'),
              const Text('Requested line limit: 200'),
              Text('Truncated: ${content?.truncated ?? missingContentLabel}'),
            ],
          ),
        ),
        const SizedBox(height: 8),
        _readOnlyText(
          content?.text ?? (source.loading ? 'Loading source…' : ''),
        ),
      ],
    );
  }

  ArtifactData? _findArtifact(WireId id) {
    for (final artifact in artifacts) {
      if (artifact.id == id) return artifact;
    }
    return null;
  }

  Future<void> _startJob(Operation operation, {JobData? waitingJob}) async {
    final artifact = waitingJob == null
        ? selectedArtifact
        : _findArtifact(waitingJob.request.artifactId);
    if (artifact == null) {
      setState(
        () => error = 'The imported artifact has no server identity. Refresh artifacts before starting analysis.',
      );
      return;
    }
    if (!session.operator) {
      setState(
        () => error = 'An authenticated operator session is required to approve this analysis.',
      );
      return;
    }
    final artifactId = artifact.id;
    final appId = artifact.appId;
    final digest = artifact.sha256;
    if (appId.isEmpty) {
      setState(
        () => error = 'The artifact is missing app identity or SHA-256; scoped approval cannot be requested.',
      );
      return;
    }
    ArtifactData? comparison;
    if (operation == Operation.diff) {
      final comparisonId = waitingJob == null
          ? selectedComparison
          : waitingJob.request.compareArtifactId;
      if (comparisonId != null) comparison = _findArtifact(comparisonId);
      if (comparison == null || comparison.appId.isEmpty) {
        setState(
          () => error = 'Select an imported comparison artifact with an app identity before requesting scoped approval.',
        );
        return;
      }
    }
    final signingIdentity = artifact.signingIdentity;
    var signerAcknowledged = false;
    final missingSigner =
        signingIdentity.isEmpty ||
        (comparison != null && comparison.signingIdentity.isEmpty);
    final expiresAt = DateTime.now().toUtc().add(const Duration(minutes: 10));
    final scope = [
      'Operation: ${operation.wire}',
      'App: $appId\nArtifact SHA-256: $digest\nVariant SHA-256: ${artifact.variantSha256.isEmpty ? 'not applicable' : artifact.variantSha256}\nSelected APK members: ${artifact.selectedAPKs.isEmpty ? 'none' : artifact.selectedAPKs.join(', ')}\nSigning identity: ${signingIdentity.isEmpty ? 'unavailable' : signingIdentity}',
      if (comparison != null)
        'Comparison app: ${comparison.appId}\nComparison artifact SHA-256: ${comparison.sha256}\nComparison variant SHA-256: ${comparison.variantSha256.isEmpty ? 'not applicable' : comparison.variantSha256}\nComparison selected APK members: ${comparison.selectedAPKs.isEmpty ? 'none' : comparison.selectedAPKs.join(', ')}\nComparison signing identity: ${comparison.signingIdentity.isEmpty ? 'unavailable' : comparison.signingIdentity}',
      'Approval expires at: ${expiresAt.toIso8601String()}',
    ].join('\n');
    final approved = await showDialog<bool>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, updateDialog) => AlertDialog(
          title: const Text('Approve artifact analysis?'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                _readOnlyText(scope),
                if (missingSigner)
                  CheckboxListTile(
                    value: signerAcknowledged,
                    onChanged: (value) =>
                        updateDialog(() => signerAcknowledged = value == true),
                    title: const Text(
                      'I acknowledge that the signing identity is unavailable.',
                    ),
                  ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Refuse'),
            ),
            FilledButton(
              onPressed: missingSigner && !signerAcknowledged
                  ? null
                  : () => Navigator.pop(context, true),
              child: const Text('Approve once'),
            ),
          ],
        ),
      ),
    );
    if (approved != true || !mounted) {
      return;
    }
    await _act(
      () async {
        ConsentData? comparisonConsent;
        if (comparison != null) {
          comparisonConsent = await api.consent(
            ConsentRequest(
              appId: comparison.appId,
              artifactSha256: comparison.sha256,
              signingIdentity: comparison.signingIdentity,
              signerAcknowledged: signerAcknowledged,
              actions: [operation.wire],
              expiresAt: expiresAt,
              variantSha256: comparison.variantSha256,
            ),
          );
        }
        final consent = await api.consent(
          ConsentRequest(
            appId: appId,
            artifactSha256: digest,
            signingIdentity: signingIdentity,
            variantSha256: artifact.variantSha256,
            signerAcknowledged: signerAcknowledged,
            actions: [operation.wire],
            jobId: waitingJob?.id,
            compareConsentId: waitingJob == null ? null : comparisonConsent?.id,
            expiresAt: expiresAt,
          ),
        );
        if (waitingJob != null) {
          return consent;
        }
        final created = await api.createJob(
          JobRequest(
            operation: operation,
            artifactId: artifactId,
            consentId: consent.id,
            compareArtifactId: comparison?.id,
            compareConsentId: comparisonConsent?.id,
            backend: operation == Operation.decompile
                ? backendInput.text.trim()
                : '',
            abi: operation == Operation.decompile ? abiInput.text.trim() : '',
          ),
        );
        if (mounted) {
          setState(() => jobView = JobViewData(id: created.id, job: created));
        }
        return created;
      },
      '${switch (operation) {
        Operation.detect => 'Detection',
        Operation.decompile => 'Decompile',
        Operation.diff => 'Build comparison',
        Operation.simulate => 'Simulation',
      }} ${waitingJob == null ? 'job created' : 'approval submitted'}',
    );
  }

  Future<void> _approveWaitingJob(JobData job) async {
    if (job.request.operation != Operation.simulate) {
      await _startJob(job.request.operation, waitingJob: job);
      return;
    }
    try {
      final deviceId = job.request.deviceId;
      final scenarioId = job.request.scenarioId;
      if (deviceId == null || scenarioId == null) {
        invalidResponse('simulation target IDs');
      }
      final checked = await api.preflight(
        job.request.artifactId,
        deviceId,
        scenarioId,
      );
      if (!mounted) return;
      if (!checked.ready) {
        setState(
          () => error =
              'Simulation preflight is not ready.\n${checked.checks.map((check) => '${check.id}: ${check.reason}').join('\n')}',
        );
        return;
      }
      await _consentAndRun(waitingJob: job, checkedPreflight: checked);
    } catch (e) {
      if (mounted) setState(() => error = _errorText(e));
    }
  }

  String searchResult = '';
  Future<void> _searchFiles() async {
    try {
      final result = await api.searchFiles(selectedJob!, search.text.trim());
      if (mounted) {
        setState(() => searchResult = result.toString());
      }
    } catch (e) {
      if (mounted) {
        setState(() => error = _errorText(e));
      }
    }
  }

  Future<void> _loadFiles(WireId id) async {
    final generation = ++_fileListGeneration;
    _sourceReadGeneration++;
    setState(() {
      jobView = JobViewData(id: id);
      sourceSelection = null;
      searchResult = '';
    });
    try {
      final loaded = await api.files(id);
      if (mounted && generation == _fileListGeneration) {
        setState(() => jobView = JobViewData(id: id, files: loaded));
      }
    } catch (e) {
      if (mounted && generation == _fileListGeneration) {
        setState(() => error = _errorText(e));
      }
    }
  }

  Future<void> _readFile(FileData file) async {
    final jobId = jobView.id;
    if (jobId == null) return;
    final generation = ++_sourceReadGeneration;
    setState(() {
      sourceSelection = (
        jobId: jobId,
        file: file,
        content: null,
        loading: true,
      );
    });
    try {
      final value = await api.readFile(file.id);
      if (!mounted || generation != _sourceReadGeneration) return;
      setState(() {
        sourceSelection = (
          jobId: jobId,
          file: file,
          content: value,
          loading: false,
        );
      });
    } catch (e) {
      if (mounted && generation == _sourceReadGeneration) {
        setState(() {
          sourceSelection = (
            jobId: jobId,
            file: file,
            content: null,
            loading: false,
          );
          error = _errorText(e);
        });
      }
    }
  }

  Widget _jobs() => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      const Text(
        'Job state is refreshed from the service. Cancellation may enter restoring; wait for the terminal authoritative state.',
      ),
      for (final job in jobs)
        Card(
          child: ListTile(
            title: Text('${job.request.operation.wire} · ${job.state.wire}'),
            subtitle: Text('${job.id} · ${job.message}'),
            onTap: () => _selectJob(job.id),
            trailing: Wrap(
              children: [
                if (!job.state.terminal)
                  IconButton(
                    tooltip: 'Cancel job',
                    onPressed: () => _act(
                      () => api.cancel(job.id),
                      'Cancellation requested',
                    ),
                    icon: const Icon(Icons.cancel_outlined),
                  ),
                IconButton(
                  tooltip: 'Refresh job',
                  onPressed: () => _selectJob(job.id),
                  icon: const Icon(Icons.refresh),
                ),
              ],
            ),
          ),
        ),
      if (selectedJob != null) ..._reportWidgets(),
    ],
  );
  Future<void> _selectJob(WireId id) async {
    JobData? listedJob;
    for (final job in jobs) {
      if (job.id == id) {
        listedJob = job;
        break;
      }
    }
    setState(() => jobView = JobViewData(id: id, job: listedJob));
    try {
      final result = await api.job(id);
      ReportData? loadedReport;
      List<FindingData> loadedFindings = const [];
      if (result.state == JobState.succeeded) {
        loadedReport = await api.report(id);
        loadedFindings = await api.findings(id);
      }
      if (!mounted || selectedJob != id) return;
      setState(() {
        jobView = JobViewData(
          id: id,
          job: result,
          report: loadedReport,
          findings: loadedFindings,
        );
        data = DashboardData(
          session: data.session,
          capabilities: data.capabilities,
          artifacts: data.artifacts,
          jobs: List.unmodifiable(
            data.jobs.map((job) => job.id == id ? result : job),
          ),
          catalog: data.catalog,
          scenarios: data.scenarios,
        );
      });
    } catch (e) {
      if (mounted) {
        setState(() => error = _errorText(e));
      }
    }
  }

  List<Widget> _reportWidgets() {
    final filtered = findings.where((finding) {
      final severityMatches =
          selectedSeverity == null ||
          selectedSeverity == 'All' ||
          finding.severity == selectedSeverity;
      final query = findingFilter.text.toLowerCase().trim();
      final queryMatches =
          query.isEmpty ||
          '${finding.title} ${finding.description} ${finding.checkId}'
              .toLowerCase()
              .contains(query);
      return severityMatches && queryMatches;
    });
    return [
      if (selectedJobData case final job?
          when job.state == JobState.waitingForConsent)
        FilledButton(
          onPressed: busy || !session.operator
              ? null
              : () => _approveWaitingJob(job),
          child: const Text('Review and approve waiting job'),
        ),
      if (selectedJobData?.result case final result?)
        ListTile(
          title: Text(
            'Job outcome: ${result.outcome.wire} · ${result.coverageStatus.isEmpty ? 'coverage not reported' : result.coverageStatus}',
          ),
          subtitle: Text(
            '${result.summary}\nCoverage: ${result.coverage.join(', ')}',
          ),
        ),
      if (report != null) ...[
        ListTile(
          title: Text('Report · ${report!.outcome.wire}'),
          subtitle: Text('Limitations: ${report!.limitations.join('\n')}'),
        ),
        OutlinedButton.icon(
          onPressed: selectedJob == null
              ? null
              : () => api.downloadReport(
                  'bulwark-report-$selectedJob.json',
                  const JsonEncoder.withIndent('  ').convert(report!.toJson()),
                ),
          icon: const Icon(Icons.download),
          label: const Text('Export report JSON'),
        ),
        for (final check in report!.checks)
          ExpansionTile(
            title: Text('${check.id} · ${check.outcome.wire}'),
            subtitle: Text(check.reason),
            children: [
              for (final evidence in check.evidence)
                ListTile(
                  dense: true,
                  title: Text('${evidence.kind} · ${evidence.source}'),
                  subtitle: Text('${evidence.detail} ${evidence.location}'),
                ),
            ],
          ),
      ],
      if (findings.isNotEmpty) ...[
        DropdownButtonFormField<String>(
          initialValue: selectedSeverity,
          decoration: const InputDecoration(labelText: 'Filter severity'),
          items: [
            for (final value in [
              'All',
              'critical',
              'high',
              'medium',
              'low',
              'info',
            ])
              DropdownMenuItem(value: value, child: Text(value)),
          ],
          onChanged: (value) => setState(() => selectedSeverity = value),
        ),
        TextField(
          controller: findingFilter,
          decoration: const InputDecoration(
            labelText: 'Filter findings by text',
          ),
          onChanged: (_) => setState(() {}),
        ),
      ],
      for (final item in filtered)
        ExpansionTile(
          title: Text('${item.severity} · ${item.title}'),
          subtitle: Text('${item.description}\nConfidence: ${item.confidence}'),
          children: [
            for (final evidence in item.evidence)
              ListTile(
                dense: true,
                title: Text('${evidence.kind} · ${evidence.source}'),
                subtitle: Text('${evidence.detail} ${evidence.location}'),
              ),
          ],
        ),
    ];
  }

  Future<void> _install(String tool) async {
    if (tool.trim().isEmpty) {
      setState(
        () => error =
            'Enter a tool identifier before reviewing its installation plan.',
      );
      return;
    }
    try {
      final plan = await api.toolPlan(tool);
      if (!mounted) {
        return;
      }
      if (!session.authenticated || session.role != 'operator') {
        setState(
          () => error = 'An authenticated operator session is required to request tool installation.',
        );
        return;
      }
      final details = [
        'Version: ${plan.version}',
        'Revision: ${plan.revision}',
        'Source: ${plan.sourceUrl}',
        'SHA-256: ${plan.sourceSha256}',
        'License: ${plan.license}',
        'Destination: ${plan.destination}',
        for (final dependency in plan.dependencies)
          'Dependency: ${dependency.name}\nRevision: ${dependency.revision}\nSource: ${dependency.source}\nSHA-256: ${dependency.sha256}\nLicense: ${dependency.license} (${dependency.licenseFile})',
        'Prerequisites: ${plan.prerequisites}',
        'Limitations: ${plan.limitations}',
      ].join('\n');
      if (!plan.installable) {
        setState(
          () => error =
              'Installation is unavailable: ${plan.reason.isEmpty ? 'the service did not mark this pinned tool installable.' : plan.reason}\n$details',
        );
        return;
      }
      final approved = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text('Install ${plan.tool}?'),
          content: SingleChildScrollView(child: _readOnlyText(details)),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Refuse'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: const Text('Approve installation'),
            ),
          ],
        ),
      );
      if (approved != true || !mounted) {
        return;
      }
      await _act(() async {
        final request = await api.install(tool);
        final id = request.id;
        if (mounted) {
          setState(() {
            activeInstallationId = id;
            installationStatus = request;
          });
        }
        var status = await api.installation(id);
        for (
          var attempt = 0;
          attempt < 60 && status.state.isPending;
          attempt++
        ) {
          await Future<void>.delayed(const Duration(seconds: 2));
          if (mounted) {
            setState(() => installationStatus = status);
          }
          status = await api.installation(id);
        }
        if (mounted) {
          setState(() => installationStatus = status);
        }
        if (status.state.isPending) {
          throw const ApiException(
            0,
            'installation_status_timeout',
            'Installation is still in progress; refresh tool status to retrieve the service state.',
          );
        }
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text('Installation state: ${status.state.wire}')),
          );
        }
        return status;
      }, 'Installation request submitted');
    } catch (e) {
      if (mounted) {
        setState(() => error = _errorText(e));
      }
    }
  }

  Future<void> _refreshInstallationStatus() async {
    final id = activeInstallationId;
    if (id == null) {
      return;
    }
    try {
      final status = await api.installation(id);
      if (mounted) {
        setState(() => installationStatus = status);
      }
    } catch (e) {
      if (mounted) {
        setState(() => error = _errorText(e));
      }
    }
  }

  Widget _toolchains() => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      const Text(
        'Optional tools are installed only through an operator-approved, pinned installation. The service reports source, license, version and destination.',
      ),
      const SizedBox(height: 12),
      for (final item in capabilities.capabilities)
        Card(
          child: ListTile(
            title: Text(item.id),
            subtitle: Text(
              [
                item.status,
                if (item.version.isNotEmpty)
                  'Detected version: ${item.version}',
                if (item.expectedVersion.isNotEmpty)
                  'Expected pin: ${item.expectedVersion}',
                if (item.requiredHostPlatforms.isNotEmpty)
                  'Required host platforms: ${item.requiredHostPlatforms.join(', ')}',
                if (item.reason.isNotEmpty) item.reason,
              ].join('\n'),
            ),
          ),
        ),
      if (activeInstallationId != null)
        ListTile(
          title: Text('Installation ${activeInstallationId!}'),
          subtitle: Text(
            [
              installationStatus?.state.wire ?? 'Status not yet retrieved',
              if (installationStatus?.error case final failure?)
                '${failure.code}: ${failure.message}',
            ].join('\n'),
          ),
          trailing: IconButton(
            tooltip: 'Refresh installation status',
            onPressed: busy ? null : _refreshInstallationStatus,
            icon: const Icon(Icons.sync),
          ),
        ),
      const Text(
        'Only tool IDs accepted by the operator service can be installed. Installation remains pending until the service reports its state.',
      ),
      TextField(
        key: const ValueKey('tool-identifier'),
        controller: toolNameInput,
        decoration: const InputDecoration(
          labelText: 'Pinned tool identifier',
          hintText: 'Enter an identifier supported by the local service',
        ),
      ),
      FilledButton.tonal(
        key: const ValueKey('review-tool-plan'),
        onPressed: () => _install(toolNameInput.text.trim()),
        child: const Text('Review installation plan'),
      ),
      OutlinedButton.icon(
        onPressed: busy ? null : _refresh,
        icon: const Icon(Icons.sync),
        label: const Text('Refresh tool status'),
      ),
    ],
  );
  @override
  void dispose() {
    pollTimer?.cancel();
    search.dispose();
    findingFilter.dispose();
    backendInput.dispose();
    abiInput.dispose();
    toolNameInput.dispose();
    super.dispose();
  }
}

class _APKSelectionDialog extends StatefulWidget {
  const _APKSelectionDialog({required this.candidates});
  final List<APKMemberData> candidates;
  @override
  State<_APKSelectionDialog> createState() => _APKSelectionDialogState();
}

class _APKSelectionDialogState extends State<_APKSelectionDialog> {
  String? basePath;
  final Set<String> configurations = {};

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: const Text('Choose APK set members'),
    content: SizedBox(
      width: 560,
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxHeight: 460),
        child: ListView(
          shrinkWrap: true,
          children: [
            const SelectionArea(
              child: Text(
                'Select exactly one base APK and explicitly choose each configuration to include.',
              ),
            ),
            for (final member in widget.candidates)
              CheckboxListTile(
                value: member.base
                    ? basePath == member.path
                    : configurations.contains(member.path),
                onChanged: (selected) => setState(() {
                  if (member.base) {
                    basePath = selected == true ? member.path : null;
                  } else if (selected == true) {
                    configurations.add(member.path);
                  } else {
                    configurations.remove(member.path);
                  }
                }),
                title: Text(member.path),
                subtitle: Text(
                  '${member.base ? 'Base' : 'Split'}'
                  '${member.splitId.isEmpty ? '' : ' · split ${member.splitId}'}'
                  '${member.module.isEmpty ? '' : ' · module ${member.module}'}'
                  '${member.abis.isEmpty ? '' : ' · ABI ${member.abis.join(', ')}'}'
                  ' · min SDK ${member.minSdk} · target SDK ${member.targetSdk}',
                ),
                controlAffinity: ListTileControlAffinity.leading,
              ),
          ],
        ),
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Refuse'),
      ),
      FilledButton(
        onPressed: basePath == null
            ? null
            : () => Navigator.pop(context, [
                basePath!,
                ...configurations.toList()..sort(),
              ]),
        child: const Text('Import selected APKs'),
      ),
    ],
  );
}
