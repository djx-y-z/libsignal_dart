---
name: security-review
description: Review libsignal Dart code for security issues. Use when reviewing code changes, checking for proper API usage, verifying secure patterns, or auditing cryptographic code.
allowed-tools:
  - Read
  - Grep
  - Glob
---

# Security Review for libsignal_dart

Review code for security issues specific to this Signal Protocol library.

## Architecture Context

This library uses Flutter Rust Bridge (FRB) with libsignal-protocol (pure Rust):
- **Memory safety** is handled by Rust (no manual FFI memory management)
- **Cryptographic operations** are implemented in libsignal-protocol
- **Store callbacks** use DartFn to bridge Dart stores to Rust

## Security Categories

### A: API Usage Correctness

- [ ] Correct constructor patterns used (`PrivateKey.generate()` not manual FFI)
- [ ] Proper async/await for store operations
- [ ] Store callbacks return correct data types

### B: Store Security

- [ ] Production stores use secure storage (not in-memory)
- [ ] Session records persisted correctly (Double Ratchet state)
- [ ] Identity keys stored in secure storage (e.g., flutter_secure_storage)

```dart
// ❌ WRONG - in-memory stores lose state on restart
final sessionStore = InMemorySessionStore();

// ✅ CORRECT - production stores persist securely
final sessionStore = SecureSqliteSessionStore();
```

### C: Timing Attack Prevention

All cryptographic operations run in Rust on constant-time implementations — libsignal-protocol, and the RustCrypto crates behind `hkdfDerive` and `Aes256GcmSiv`. The one secret comparison this package makes itself (`KyberKeyPair.fromKeys`) uses `subtle`.

- [ ] Let library handle cryptographic comparisons
- [ ] Avoid comparing serialized cryptographic data directly in Dart
- [ ] Any new Rust-side comparison of secret values uses `subtle::ConstantTimeEq`, not `==`

```dart
// ✅ CORRECT - let Rust handle cryptographic verification
final isValid = publicKey.verify(message: data, signature: sig);

// ✅ CORRECT - compare public keys using library methods
final keysMatch = key1.compare(other: key2) == 0;

// ❌ AVOID - comparing serialized cryptographic data in Dart. An element-wise
// loop is not constant-time, and `==` on two Uint8Lists compares identity,
// not content — this one is false even for equal keys.
if (key1.serialize() == key2.serialize()) { ... }
```

### D: Timestamps

Every timestamp the library takes or returns is milliseconds since the Unix
epoch. `DateTime.now().millisecondsSinceEpoch` is right as it is: the number is
the same for a local `DateTime` and a UTC one.

- [ ] Timestamps passed as `millisecondsSinceEpoch`, not seconds or microseconds
- [ ] A date written in the code uses `DateTime.utc`, not `DateTime`
- [ ] Certificate validation gets the current time, not a stored or fixed one

```dart
// ✅ CORRECT
final now = BigInt.from(DateTime.now().millisecondsSinceEpoch);
final expiration = DateTime.utc(2027, 1, 1);

// ❌ WRONG - midnight in the device's time zone
final expiration = DateTime(2027, 1, 1);
```

### E: Key Material Handling

- [ ] Private keys not logged or printed
- [ ] Serialized keys not stored in plain text
- [ ] Keys not included in error messages

```dart
// ❌ WRONG - exposes key material
print('Generated key: ${privateKey.serialize()}');
throw Exception('Failed with key: $keyBytes');

// ✅ CORRECT - no key material in logs
print('Generated new private key');
throw Exception('Key operation failed');
```

### F: Certificate Validation

- [ ] Trust roots properly configured
- [ ] Certificate expiration checked
- [ ] Server certificates validated before use
- [ ] A `verificationFailure` never changes configuration (trust root, clock)
      or makes the app fall back to unsealed sending

`validateSenderCertificate` never returns `false`: every failure throws a
`LibSignalException`, so treat any exception as "not valid" (the example is
`SECURITY.md` section F's).

```dart
// ✅ CORRECT - validate before use
try {
  validateSenderCertificate(
    certificate: certificateBytes,
    trustRoot: serverTrustRoot.serialize(),
    timestamp: BigInt.from(DateTime.now().millisecondsSinceEpoch),
  );
} on LibSignalException {
  return; // do not use the certificate
}
```

### G: Error Handling

- [ ] Cryptographic failures don't leak information
- [ ] Proper exception types used
- [ ] Errors logged without sensitive data

```dart
// ✅ CORRECT
try {
  final plaintext = await cipher.decrypt(senderAddress, message);
} on LibSignalException catch (e) {
  // The code says what failed. No message, no key, and not who sent it
  log.warning('Decryption failed: ${e.code.name}');
  rethrow;
}
```

### H: Durability and Concurrency

- [ ] Store writes durable before the ciphertext is sent / the plaintext is acted on
- [ ] Cipher operations serialized **per address at the call site**
- [ ] Deletes and pre-key consumption as durable as writes; no state rolled back on failure

Message keys are derived deterministically and the Double Ratchet has no
per-message nonce guard, so a lost write or a concurrent operation on one session
causes key reuse. Full contract: `SECURITY.md` →
*Store Durability, Write Ordering and Rollback*.

```dart
// ❌ NOT SUFFICIENT - the lock is inside the store, so it does not cover
//    load → ratchet → store; two concurrent encrypt calls still collide
class MySessionStore implements SessionStore {
  final _lock = Lock();

  @override
  Future<void> storeSession(ProtocolAddress addr, SessionRecord record) async {
    await _lock.synchronized(() => _db.insert('sessions', record.serialize()));
  }
}

// ✅ CORRECT - the lock spans the whole cipher call, keyed per address, and the
//    store write is durable before the ciphertext is released
final ciphertext = await _locks
    .putIfAbsent('${to.name()}:${to.deviceId()}', Lock.new)
    .synchronized(() => cipher.encrypt(to, body));
await transport.send(ciphertext);
```

### I: Input Validation

- [ ] Device IDs validated (1-127 range)
- [ ] UUIDs properly formatted
- [ ] Serialized data length checked

```dart
// ✅ FRB validates in Rust - but Dart code should also check
if (deviceId < 1 || deviceId > 127) {
  throw ArgumentError('Device ID must be 1-127');
}
```

### J: Initialization

- [ ] `LibSignal.init()` called before use
- [ ] Proper cleanup on app termination (optional)

```dart
void main() async {
  await LibSignal.init();  // Initialize FRB
  runApp(MyApp());
}
```

## Quick Checklist

```
[ ] No in-memory stores in production code
[ ] No key material in logs/errors
[ ] Timestamps in milliseconds since the epoch, written dates in UTC
[ ] Cryptographic comparisons via library methods (not raw bytes)
[ ] Proper async/await for store operations
[ ] LibSignal.init() called at startup
[ ] Store writes durable before output is released (fsync / committed transaction)
[ ] Cipher calls serialized per address at the call site (not a store-internal lock)
```

## Red Flags

- `InMemorySessionStore` in production code
- `print()` or logging with key bytes
- A fixed or stored time passed as a certificate check's `timestamp`
- Comparing serialized cryptographic data with `==` in Dart
- Missing `await` on store operations
- A store write that returns before it is flushed (in-memory buffer, write-behind
  cache, `unawaited(...)`, SQLite `synchronous = OFF`/`NORMAL`)
- Concurrent cipher calls for one address (`unawaited(cipher.encrypt(...))`, a
  lock placed inside the store instead of around the call)
- Certificate validation without timestamp check

## Example Review Output

```
## Security Review: lib/src/my_feature.dart

### Issues Found

1. **Line 45**: Using in-memory store in production
   - Category: B
   - Severity: HIGH
   - Fix: Implement persistent secure storage

2. **Line 78**: Certificate expiration written as `DateTime(2027, 1, 1)`
   - Category: D
   - Severity: LOW
   - Fix: Change to `DateTime.utc(2027, 1, 1)`

3. **Line 102**: Key bytes logged
   - Category: E
   - Severity: HIGH
   - Fix: Remove key material from log statement

### Recommendations

- Hold a lock per address around each cipher call, not inside the store
- Validate device IDs before creating addresses
```

## Files to Review

| Area | Files |
|------|-------|
| Store implementations | `lib/src/stores/**/*.dart` |
| Session operations | `lib/src/protocol/*.dart` |
| Certificate handling | `lib/src/sealed_sender/*.dart` |
| Group messaging | `lib/src/groups/*.dart` |

## Reference

- See `SECURITY.md` for full security guidelines
- See `.claude/skills/stores-implementation/SKILL.md` for production store patterns
