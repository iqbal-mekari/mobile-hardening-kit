// OWNED synthetic Bulwark canary. No secrets, PII, or network access.
import 'package:flutter/material.dart';

const String mhkCanaryToken = 'MHK_CANARY_ALPHA_7f3e9c';
const String mhkCanaryEndpoint = 'https://canary.mhk.invalid/api/v1/ping';

class MhkCanaryVault {
  const MhkCanaryVault(this.mhkSeed);

  final int mhkSeed;

  int mhkComputeChecksum(String input) {
    var acc = mhkSeed;
    for (final unit in input.codeUnits) {
      acc = (acc * 31 + unit) & 0x7fffffff;
    }
    return acc;
  }

  String mhkRevealLabel() => 'MHK_CANARY_LABEL_${mhkComputeChecksum(mhkCanaryToken)}';
}

class MhkPinningConfig {
  const MhkPinningConfig(this.mhkHost, this.mhkPins);

  final String mhkHost;
  final List<String> mhkPins;

  bool mhkMatches(String pin) => mhkPins.contains(pin);
}

class MhkCanaryApp extends StatelessWidget {
  const MhkCanaryApp({super.key});

  @override
  Widget build(BuildContext context) {
    const vault = MhkCanaryVault(17);
    const pins = MhkPinningConfig(
      'canary.mhk.invalid',
      ['sha256/MHK_CANARY_PIN_b41d'],
    );
    final checksum = vault.mhkComputeChecksum(mhkCanaryToken);
    final label = vault.mhkRevealLabel();
    final pinMatches = pins.mhkMatches('sha256/MHK_CANARY_PIN_b41d');
    return MaterialApp(
      home: Scaffold(
        body: Center(
          child: Text(
            '$label $checksum $pinMatches $mhkCanaryEndpoint ${pins.mhkHost}',
          ),
        ),
      ),
    );
  }
}

void main() => runApp(const MhkCanaryApp());
