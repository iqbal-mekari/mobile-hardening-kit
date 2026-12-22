import 'package:flutter_test/flutter_test.dart';
import 'package:mhk_canary/main.dart';

void main() {
  test('checksum is deterministic and seed-dependent', () {
    const first = MhkCanaryVault(17);
    const second = MhkCanaryVault(17);
    const otherSeed = MhkCanaryVault(18);
    expect(first.mhkComputeChecksum('fixture'), second.mhkComputeChecksum('fixture'));
    expect(first.mhkComputeChecksum('fixture'), isNot(otherSeed.mhkComputeChecksum('fixture')));
  });

  test('label exposes the stable synthetic marker', () {
    expect(const MhkCanaryVault(17).mhkRevealLabel(), startsWith('MHK_CANARY_LABEL_'));
  });

  test('pin lookup accepts only configured synthetic values', () {
    const config = MhkPinningConfig('canary.mhk.invalid', ['sha256/MHK_CANARY_PIN_b41d']);
    expect(config.mhkMatches('sha256/MHK_CANARY_PIN_b41d'), isTrue);
    expect(config.mhkMatches('sha256/not-configured'), isFalse);
  });
}
