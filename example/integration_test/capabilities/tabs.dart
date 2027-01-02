import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter_test/flutter_test.dart';

import '../support/harness.dart';
import '../support/party.dart';
import '../support/shared_channel.dart';

const _distributionId = '89abcdef-0123-4567-89ab-cdef01234567';

/// The application open in more than one tab: `lib/src/platform/rust_api_web.dart`.
void tabCapabilities() {
  if (!kIsWeb) return;
  group('tabs of one site', () {
    capability('no other tab gets the calls to the stores', () async {
      final alice = Party('alice', 1111);
      final heard = await callsHeardByOtherTabs(() async {
        await alice.group.createDistributionMessage(
          alice.address,
          _distributionId,
        );
        await alice.group.encrypt(
          alice.address,
          _distributionId,
          bytesOf('for this tab'),
        );
      });
      expect(heard, 0);
    });
  });
}
