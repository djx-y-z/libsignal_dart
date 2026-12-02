// What libsignal v0.108 refuses that v0.107 accepted, through this package's
// API: a Kyber public key with an unreduced coefficient (v0.108.8), and a
// pre-key message carrying the base key of a session this side started
// (v0.108.0). Each is refused with its code, and nothing is stored.
import 'dart:convert';
import 'dart:typed_data';

import 'package:libsignal/libsignal.dart';
import 'package:test/test.dart';

import '../test_helpers/session_helpers.dart';
import '../test_helpers/test_party.dart';

/// [key] serialized with its first coefficient set to 3329, the modulus,
/// which FIPS 203's modulus check refuses. Byte 0 is the key type; the
/// coefficients follow as 12-bit little-endian values. Upstream's own test
/// builds the bad key the same way.
List<int> unreducedKyberKey(KyberPublicKey key) {
  final bytes = Uint8List.fromList(key.serialize());
  bytes[1] = 0x01;
  bytes[2] = (bytes[2] & 0xF0) | 0x0D;
  return bytes;
}

Matcher throwsCode(LibSignalErrorCode code, String text) => throwsA(
  isA<LibSignalException>()
      .having((e) => e.code, 'code', code)
      .having((e) => e.message, 'message', contains(text)),
);

void main() {
  setUpAll(LibSignal.init);
  tearDownAll(LibSignal.cleanup);

  group('a Kyber public key with an unreduced coefficient', () {
    test(
      'is refused by processPreKeyBundle, and no session is stored',
      () async {
        final alice = TestParty.create(name: 'alice', registrationId: 111);
        final bob = generateRemotePartyKeys(registrationId: 222);
        final badKey = unreducedKyberKey(bob.kyberPreKey);
        // Signed again, so it is the key itself that is refused and not the
        // bundle's signature over it.
        final signature = bob.identityKeyPair.sign(message: badKey);
        final bundle = PreKeyBundle(
          registrationId: bob.registrationId,
          deviceId: bob.deviceId,
          preKeyId: bob.preKeyId,
          preKeyPublic: bob.preKeyPublic.serialize(),
          signedPreKeyId: bob.signedPreKeyId,
          signedPreKeyPublic: bob.signedPreKeyPublic.serialize().toList(),
          signedPreKeySignature: bob.signedPreKeySignature.toList(),
          identityKey: bob.identityKeyPair.publicKey.toList(),
          kyberPreKeyId: bob.kyberPreKeyId,
          kyberPreKeyPublic: badKey,
          kyberPreKeySignature: signature.toList(),
        );
        final bobAddress = ProtocolAddress(name: 'bob', deviceId: 1);

        await expectLater(
          alice.sessionBuilder.processPreKeyBundle(bobAddress, bundle),
          throwsCode(LibSignalErrorCode.invalidKey, 'bad KEM public key'),
        );
        expect(await alice.sessionStore.containsSession(bobAddress), isFalse);
        expect(await alice.identityKeyStore.getIdentity(bobAddress), isNull);
      },
    );

    test('is refused by KyberKeyPair.fromKeys as a key, not a mismatch', () {
      final pair = KyberKeyPair.generate();
      final badKey = KyberPublicKey.deserialize(
        bytes: unreducedKyberKey(pair.getPublicKey()),
      );
      expect(
        () => KyberKeyPair.fromKeys(
          publicKey: badKey,
          secretKey: pair.getSecretKey(),
        ),
        throwsCode(LibSignalErrorCode.invalidKey, 'bad KEM public key'),
      );
    });
  });

  test('a pre-key message sent back to the side that started the session is '
      'refused, and the session is left as it was', () async {
    final alice = TestParty.create(name: 'alice', registrationId: 111);
    final bob = TestParty.create(name: 'bob', registrationId: 222)
      ..generatePreKeys();
    await alice.sessionBuilder.processPreKeyBundle(
      bob.address,
      bob.getBundle(),
    );
    final sent = await alice.sessionCipher.encrypt(
      bob.address,
      utf8.encode('hello'),
    );
    expect(sent.isPreKeyMessage, isTrue);
    final before = (await alice.sessionStore.loadSession(
      bob.address,
    ))!.serialize();

    // Reflected: Alice's own message arrives at Alice, as if from Bob.
    await expectLater(
      alice.sessionCipher.decrypt(bob.address, sent),
      throwsCode(
        LibSignalErrorCode.invalidMessage,
        'references a locally initiated session',
      ),
    );
    final after = (await alice.sessionStore.loadSession(
      bob.address,
    ))!.serialize();
    expect(after, equals(before));

    // The real delivery still works.
    final aliceAddress = ProtocolAddress(name: 'alice', deviceId: 1);
    expect(
      utf8.decode(await bob.sessionCipher.decrypt(aliceAddress, sent)),
      'hello',
    );
  });
}
