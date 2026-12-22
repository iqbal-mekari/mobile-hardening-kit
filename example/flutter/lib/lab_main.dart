import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'owned_lab_collector.dart';

const _labVariant = String.fromEnvironment(
  'MHK_LAB_VARIANT',
  defaultValue: 'control',
);

const _validLabVariant = _labVariant == 'control' || _labVariant == 'changed';

void main() => runApp(const OwnedLabApp());

class OwnedLabApp extends StatefulWidget {
  const OwnedLabApp({super.key});

  @override
  State<OwnedLabApp> createState() => _OwnedLabAppState();
}

class _OwnedLabAppState extends State<OwnedLabApp> {
  String _status = 'Connecting to owned lab bridge…';
  String get _applicationId => switch (defaultTargetPlatform) {
    TargetPlatform.android => 'com.mekari.mobile_hardening_kit_example.lab',
    TargetPlatform.iOS => 'com.mekari.mobileHardeningKitExample.lab',
    _ => 'Unsupported target',
  };
  String? _exportPath;
  Map<String, Object?>? _lastEvidence;
  late final OwnedLabCollector _collector = OwnedLabCollector(
    onStatus: (status) {
      if (mounted) setState(() => _status = status);
    },
    onExportPath: (path) {
      if (mounted) setState(() => _exportPath = path);
    },
    onEvidence: (evidence) {
      if (mounted) setState(() => _lastEvidence = evidence);
    },
  );

  @override
  void initState() {
    super.initState();
    _collector.attach().then(
      (_) {
        if (mounted) setState(() => _status = 'Ready for host commands');
      },
      onError: (Object error) {
        if (mounted) setState(() => _status = 'Bridge error: $error');
      },
    );
  }

  @override
  void dispose() {
    _collector.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Bulwark Owned Lab',
    home: Scaffold(
      appBar: AppBar(title: const Text('Bulwark Owned Lab')),
      body: SingleChildScrollView(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              const Text(
                'LAB — isolated, consented test target',
                style: TextStyle(fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 8),
              Text(
                'AOT variant: ${_validLabVariant ? _labVariant : 'invalid'}',
              ),
              const SizedBox(height: 16),
              Text('Application ID: $_applicationId'),
              const SizedBox(height: 8),
              Text('Collector status: $_status'),
              const SizedBox(height: 16),
              const Text('Actual last observation'),
              Text('Session: ${_lastEvidence?['session_id'] ?? '-'}'),
              Text('Action: ${_lastEvidence?['action'] ?? '-'}'),
              Text('Signals: ${_lastEvidence?['signals'] ?? '-'}'),
              const SizedBox(height: 16),
              const Text('Bounded export path'),
              SelectableText(_exportPath ?? 'No evidence file written yet'),
              const SizedBox(height: 16),
              const Text(
                'This app reports actual kit observations only. It does not '
                'enforce integrity or change device settings.',
              ),
            ],
          ),
        ),
      ),
    ),
  );
}
