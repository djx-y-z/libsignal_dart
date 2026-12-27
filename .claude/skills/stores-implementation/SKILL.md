---
name: stores-implementation
description: Implement Signal Protocol stores for libsignal_dart. Use when implementing SessionStore, IdentityKeyStore, PreKeyStore, SignedPreKeyStore, KyberPreKeyStore, or SenderKeyStore for production use.
---

# Stores Implementation Guide

Guide for implementing Signal Protocol stores for production use.

## Why Stores Are Required

Signal Protocol uses the Double Ratchet algorithm:
- Each message changes session state (ratchet advances)
- State must be persisted for correct encryption/decryption
- Without stores, repeated operations will fail or produce incorrect results

## Architecture

Stores are Dart interfaces that provide persistence for the Signal Protocol. The FRB layer uses DartFn callbacks to access stores during cryptographic operations.

```
┌─────────────────────────────────────────────┐
│            Your Application                  │
├─────────────────────────────────────────────┤
│  Store Interfaces (SessionStore, etc.)       │  ← You implement these
├─────────────────────────────────────────────┤
│  FRB Callbacks (DartFn)                      │  ← Bridges Dart to Rust
├─────────────────────────────────────────────┤
│  libsignal-protocol (Rust)                   │  ← Cryptographic operations
└─────────────────────────────────────────────┘
```

## Store Types

| Store | Purpose | Required For |
|-------|---------|--------------|
| `SessionStore` | Session state (Double Ratchet) | Encrypt/Decrypt messages |
| `IdentityKeyStore` | Identity keys & trust | All operations |
| `PreKeyStore` | One-time pre-keys | New session establishment |
| `SignedPreKeyStore` | Signed pre-keys | New session establishment |
| `KyberPreKeyStore` | Post-quantum keys | New session (with Kyber) |
| `SenderKeyStore` | Group session keys | Group messaging |

## Minimum Required Stores

What each operation reads or writes:

| Operation | Session | Identity | PreKey | SignedPreKey | KyberPreKey | SenderKey |
|-----------|:-------:|:--------:|:------:|:------------:|:-----------:|:---------:|
| Build a session from a bundle | Yes | Yes | - | - | - | - |
| Encrypt; decrypt on an existing session | Yes | Yes | - | - | - | - |
| Decrypt a pre-key message (new session) | Yes | Yes | Yes | Yes | Yes | - |
| Group messaging | - | Own key pair | - | - | - | Yes |

`SessionCipher` and `SealedSenderCipher` take the first five stores in their
constructor whatever you call on them: a message to decrypt can be a pre-key
message.

## The Interfaces

Implement the files in `lib/src/stores/`, not a list copied from here. Their
docstrings are the contract, and each interface has to be implemented whole:

| Interface | File | Easy to get wrong |
|-----------|------|-------------------|
| `SessionStore` | `session_store.dart` | `deleteSession` and `deleteAllSessions` must be as durable as a write |
| `IdentityKeyStore` | `identity_key_store.dart` | Trust goes through `getIdentity`: the ciphers never call `isTrustedIdentity`, so a policy written there applies to no message |
| `PreKeyStore` | `pre_key_store.dart` | `removePreKey` must be durable before the plaintext is used |
| `SignedPreKeyStore` | `signed_pre_key_store.dart` | Keep a replaced key until messages made with it have arrived |
| `KyberPreKeyStore` | `kyber_pre_key_store.dart` | `markKyberPreKeyUsed` answers `false` for an agreement recorded before, and never throws |
| `SenderKeyStore` | `sender_key_store.dart` | Keyed by `SenderKeyName` (sender and distribution ID); the record is raw bytes |

`saveIdentity` returns `true` for a new identity as well as for a changed one, and
is called on almost every message, so make an unchanged save cheap.

A callback must not throw: a Dart exception inside a store call panics the Rust
worker instead of coming back as an error, and on the web the call never
completes.

## Implementation Checklist

### 1. Choose Storage Backend

| Backend | Pros | Cons |
|---------|------|------|
| SQLite (sqflite/drift) | Fast, reliable, ACID, `synchronous = FULL` gives real durability | More complex setup |
| Hive | Simple, fast | No ACID guarantees — do not use for session/sender-key state |
| flutter_secure_storage | Encrypted at rest | Slower, size limits, no durability guarantee |
| SharedPreferences | Simple | Not for large data, no durability guarantee |

**Recommendation:** SQLite (with `synchronous = FULL`, plus `PRAGMA fullfsync = ON`
on Apple platforms) for session, sender-key and pre-key state;
flutter_secure_storage for identity keys.

A backend without a durability guarantee is not merely slower to persist — see
step 3. Session and sender-key records must be flushed before the operation's
output is released.

### 2. Implement Serialization

Every record but the sender key's, which is bytes already, serializes to
`Uint8List`:

```dart
// Serialize to store
final bytes = record.serialize();
await storage.put(key, bytes);

// Deserialize when loading
final bytes = await storage.get(key);
if (bytes != null) {
  return SessionRecord.deserialize(bytes: bytes);
}
return null;
```

### 3. Durability and Concurrency (the part that breaks crypto if wrong)

libsignal derives message keys deterministically from stored state and the Double
Ratchet has **no per-message random nonce guard**. A session write that is lost to
a crash, or a session that is rolled back, makes the next send encrypt a
different plaintext under an already-used key and IV. Two rules follow — see
`SECURITY.md` → *Store Durability, Write Ordering and Rollback* for the full
contract.

**Rule 1 — durable before release.** The write must be on stable storage before
the operation's output is released. The library awaits every store callback
before returning a ciphertext/plaintext, so satisfy this either inside the
callback or with a transaction around the cipher call:

```dart
// (a) durable inside the callback
@override
Future<void> storeSession(ProtocolAddress address, SessionRecord record) async {
  await _db.insert('sessions', {          // db opened with synchronous = FULL
    'name': address.name(),
    'device_id': address.deviceId(),
    'record': record.serialize(),
  }, conflictAlgorithm: ConflictAlgorithm.replace);
}

// (b) one transaction per operation — faster, and atomic across the
//     session + identity + pre-key writes a single decrypt performs
final plaintext = await _db.transaction((txn) {
  // The stores must write through `txn`, not through the outer `_db` handle.
  return cipherWithStoresOn(txn).decrypt(alice, message);
});
await handle(plaintext); // only after the commit returned
```

⚠️ **Route store writes through the ambient transaction.** A store holding its
own handle writes outside the transaction (losing atomicity *and* the commit
barrier), and in `sqflite` using `db` inside `db.transaction(...)`
[deadlocks](https://github.com/tekartik/sqflite/blob/master/sqflite/doc/troubleshooting.md)
— the operation hangs. So with sqflite, pass the `Transaction` into the stores
for the duration of the call; `drift` routes inner queries automatically because
its transactions are zone-scoped.

Deletes (`deleteSession`) and consumption (`removePreKey`,
`markKyberPreKeyUsed`) are writes with the same requirement. On failure, never
roll state backwards — drop the message instead.

**Rule 2 — serialize per address at the call site.** A lock inside the store is
not enough: `load → ratchet → store` spans the whole cipher call, so two
concurrent `encrypt` calls for one address derive the same message key with no
crash involved.

```dart
import 'package:synchronized/synchronized.dart';

// One map per store instance, not per SessionCipher.
final _locks = <String, Lock>{};

Future<CiphertextMessage> sendTo(ProtocolAddress to, Uint8List body) {
  return _locks
      .putIfAbsent('${to.name()}:${to.deviceId()}', Lock.new)
      .synchronized(() => cipher.encrypt(to, body));
}
```

`SessionCipher`, `SealedSenderCipher` and `SessionBuilder` advance the same
session, so they share one lock per address; group messaging locks per
`(sender address, distribution ID)`.

**Reference implementation:** `example_cli/lib/stores/durable_file_stores.dart`
(all six stores on a flush-before-return journal, plus `AddressLocks`) and
`example_cli/lib/demos/durable_store_demo.dart` (a conversation that survives
closing and reopening the stores).

### 4. Secure Key Storage

Keep your own identity key pair in secure storage, and make it once: a new pair
changes your safety number for every contact.

```dart
import 'dart:convert';
import 'dart:math';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:libsignal/libsignal.dart';

/// Our identity key pair and registration ID, made once and kept from then on.
Future<(IdentityKeyPair, int)> loadOwnIdentity(
  FlutterSecureStorage storage,
) async {
  final pair = await storage.read(key: 'identity_key_pair');
  final registration = await storage.read(key: 'registration_id');
  if (pair != null && registration != null) {
    return (
      IdentityKeyPair.deserialize(bytes: base64Decode(pair)),
      int.parse(registration),
    );
  }

  final newPair = IdentityKeyPair.generate();
  final newRegistration = Random.secure().nextInt(16380) + 1; // 14 bits
  await storage.write(
    key: 'identity_key_pair',
    value: base64Encode(newPair.serialize()),
  );
  await storage.write(key: 'registration_id', value: '$newRegistration');
  return (newPair, newRegistration);
}
```

Load it once at startup and hand it to your `IdentityKeyStore`. The identities of
other people belong in the database, in the same transaction as the sessions.

### 5. Key Rotation

Pre-keys should be rotated after use:

```dart
@override
Future<void> removePreKey(int preKeyId) async {
  // Pre-keys are one-time use
  await _db.delete('pre_keys', where: 'id = ?', whereArgs: [preKeyId]);
}
```

Signed pre-keys should be rotated periodically (e.g., weekly).

## Example: SQLite SessionStore

```dart
import 'dart:typed_data';

import 'package:libsignal/libsignal.dart';
import 'package:sqflite/sqflite.dart';

class SqliteSessionStore implements SessionStore {
  SqliteSessionStore(this._db);

  /// The database, or the transaction of the cipher call being made.
  final DatabaseExecutor _db;

  static Future<void> createTable(Database db) => db.execute('''
    CREATE TABLE IF NOT EXISTS sessions (
      name TEXT NOT NULL,
      device_id INTEGER NOT NULL,
      record BLOB NOT NULL,
      PRIMARY KEY (name, device_id)
    )
  ''');

  static const _oneAddress = 'name = ? AND device_id = ?';

  List<Object> _args(ProtocolAddress address) => [
    address.name(),
    address.deviceId(),
  ];

  @override
  Future<SessionRecord?> loadSession(ProtocolAddress address) async {
    final rows = await _db.query(
      'sessions',
      columns: ['record'],
      where: _oneAddress,
      whereArgs: _args(address),
    );
    if (rows.isEmpty) return null;
    return SessionRecord.deserialize(bytes: rows.single['record']! as Uint8List);
  }

  @override
  Future<void> storeSession(ProtocolAddress address, SessionRecord record) =>
      _db.insert('sessions', {
        'name': address.name(),
        'device_id': address.deviceId(),
        'record': record.serialize(),
      }, conflictAlgorithm: ConflictAlgorithm.replace);

  @override
  Future<bool> containsSession(ProtocolAddress address) async =>
      await loadSession(address) != null;

  @override
  Future<void> deleteSession(ProtocolAddress address) => _db.delete(
    'sessions',
    where: _oneAddress,
    whereArgs: _args(address),
  );

  @override
  Future<void> deleteAllSessions(String name) =>
      _db.delete('sessions', where: 'name = ?', whereArgs: [name]);

  @override
  Future<List<int>> getSubDeviceSessions(String name) async {
    final rows = await _db.query(
      'sessions',
      columns: ['device_id'],
      where: 'name = ?',
      whereArgs: [name],
    );
    return [for (final row in rows) row['device_id']! as int];
  }
}
```

## Usage with SessionBuilder/SessionCipher

```dart
// Build a session from the peer's pre-key bundle
await SessionBuilder(
  localAddress: myAddress,
  sessionStore: sessionStore,
  identityKeyStore: identityStore,
).processPreKeyBundle(recipientAddress, preKeyBundle);

// Encrypt and decrypt
final cipher = SessionCipher(
  localAddress: myAddress,
  sessionStore: sessionStore,
  identityKeyStore: identityStore,
  preKeyStore: preKeyStore,
  signedPreKeyStore: signedPreKeyStore,
  kyberPreKeyStore: kyberPreKeyStore,
);
final ciphertext = await cipher.encrypt(recipientAddress, plaintext);
```

## Testing Your Implementation

The test that catches a broken store is the one where nothing is carried over but
the file: establish a session, encrypt, close the store, open it again, encrypt
once more, and have the peer decrypt both. If the first write was lost, the second
message reuses the first one's key, and the peer refuses it with
`duplicatedMessage`.

```dart
test('a conversation survives a restart', () async {
  var db = await openStore(path);
  await SessionBuilder(
    localAddress: alice,
    sessionStore: SqliteSessionStore(db),
    identityKeyStore: identity,
  ).processPreKeyBundle(bob, bobBundle);
  final first = await cipherOver(db).encrypt(bob, utf8.encode('before'));
  await db.close();

  db = await openStore(path);
  final second = await cipherOver(db).encrypt(bob, utf8.encode('after'));

  // Bob's side runs on in-memory stores
  expect(utf8.decode(await bobCipher.decrypt(alice, first)), 'before');
  expect(utf8.decode(await bobCipher.decrypt(alice, second)), 'after');
});
```

`example_cli/lib/demos/durable_store_demo.dart` does the same with all six stores
and shows how to make Bob's keys and bundle.

## In-Memory Stores (Testing Only)

For testing, use the provided in-memory implementations:

```dart
import 'package:libsignal/libsignal.dart';

final sessionStore = InMemorySessionStore();
final identityStore = InMemoryIdentityKeyStore(
  IdentityKeyPair.generate(),
  12345, // the registration ID
);
final preKeyStore = InMemoryPreKeyStore();
final signedPreKeyStore = InMemorySignedPreKeyStore();
final kyberPreKeyStore = InMemoryKyberPreKeyStore();
final senderKeyStore = InMemorySenderKeyStore();
```

**WARNING:** In-memory stores are NOT for production use - data is lost on app restart!

## Reference Files

| Store | Interface | In-Memory Example |
|-------|-----------|-------------------|
| Session | `lib/src/stores/session_store.dart` | `in_memory/in_memory_session_store.dart` |
| Identity | `lib/src/stores/identity_key_store.dart` | `in_memory/in_memory_identity_key_store.dart` |
| PreKey | `lib/src/stores/pre_key_store.dart` | `in_memory/in_memory_pre_key_store.dart` |
| SignedPreKey | `lib/src/stores/signed_pre_key_store.dart` | `in_memory/in_memory_signed_pre_key_store.dart` |
| KyberPreKey | `lib/src/stores/kyber_pre_key_store.dart` | `in_memory/in_memory_kyber_pre_key_store.dart` |
| SenderKey | `lib/src/stores/sender_key_store.dart` | `in_memory/in_memory_sender_key_store.dart` |

Durable reference (all six stores, flush-before-return, plus per-address locks):

| File | Contents |
|------|----------|
| `example_cli/lib/stores/durable_file_stores.dart` | Append-only journal + the six stores + `AddressLocks` |
| `example_cli/lib/demos/durable_store_demo.dart` | Conversation continued after closing and reopening the stores |
| `SECURITY.md` → *Store Durability, Write Ordering and Rollback* | The contract, rollback mitigation, platform limits |
