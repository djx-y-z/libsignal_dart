# libsignal - Signal Protocol for Dart

[![pub package](https://img.shields.io/pub/v/libsignal.svg)](https://pub.dev/packages/libsignal)
[![CI](https://github.com/djx-y-z/libsignal_dart/actions/workflows/test.yml/badge.svg)](https://github.com/djx-y-z/libsignal_dart/actions/workflows/test.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/djx-y-z/246880c242ae85c452f4de0e6e91838c/raw/coverage.json)](https://gist.github.com/djx-y-z/246880c242ae85c452f4de0e6e91838c)
[![License](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Dart](https://img.shields.io/badge/dart-%3E%3D3.10.0-brightgreen.svg)](https://dart.dev)
[![Flutter](https://img.shields.io/badge/flutter-%3E%3D3.38.0-blue.svg)](https://flutter.dev)
[![libsignal](https://img.shields.io/badge/libsignal-v0.109.1-orange.svg)](https://github.com/signalapp/libsignal)

Dart bindings for [libsignal](https://github.com/signalapp/libsignal), providing Signal Protocol implementation for end-to-end encryption, sealed sender, group messaging, and secure cryptographic operations.

## Platform Support

|             | Android | iOS   | macOS  | Linux      | Windows | Web |
|-------------|---------|-------|--------|------------|---------|-----|
| **Support** | SDK 24+ | 13.0+ | 10.15+ | arm64, x64 | x64     | WASM |
| **Arch**    | arm64, armv7, x64 | arm64, x64 (sim) | arm64, x64 | arm64, x64 | x64 | wasm32 |

## Features

- **Flutter & CLI Support**: Works with Flutter apps and standalone Dart CLI applications
- **Signal Protocol**: End-to-end encryption with perfect forward secrecy (Double Ratchet, X3DH)
- **Sealed Sender**: Anonymous message sending (server won't know who sent the message)
- **Group Messaging**: Efficient group encryption using SenderKey distribution
- **Automatic Builds**: Native libraries downloaded automatically via build hooks
- **High Performance**: Direct Rust integration via Flutter Rust Bridge

## Implementation Status

Overview of wrapped functionality from the native [libsignal](https://github.com/signalapp/libsignal) library:

| Category | Status | Description |
|----------|:------:|-------------|
| Signal Protocol | ✓ | Double Ratchet, X3DH, session encryption/decryption |
| Key Management | ✓ | Ed25519, X25519, Kyber (post-quantum) |
| Pre-Keys | ✓ | Regular, signed, and Kyber pre-keys |
| Group Messaging | ✓ | SenderKey protocol for efficient group encryption |
| Sealed Sender | ✓ | Anonymous message sending with certificates |
| Fingerprints | ✓ | Safety numbers for identity verification |
| Crypto Utilities | ✓ | HKDF, AES-256-GCM-SIV |
| Store Interfaces | ✓ | All 6 store types with in-memory implementations |
| zkgroup | ✗ | Zero-knowledge groups, profile credentials |
| Registration | ✗ | Account registration service |
| Backup | ✗ | Message backup and restore |
| SVR | ✗ | Secure Value Recovery (PIN-based backup) |
| Call Links | ✗ | Call link credentials and authentication |
| Connection Manager | ✗ | Network connection handling |

<details>
<summary><strong>Detailed Implementation</strong></summary>

### Implemented Features

#### Keys

| Class | Key Methods |
|-------|-------------|
| `PrivateKey` | generate, sign, agree, serialize |
| `PublicKey` | verify, serialize, compare |
| `IdentityKeyPair` | generate, serialize, signAlternateIdentity |
| `KyberKeyPair` | generate, fromKeys, getPublicKey, getSecretKey |

#### Protocol

| Class | Key Methods |
|-------|-------------|
| `SessionCipher` | encrypt, decrypt, decryptSignalMessage, decryptPreKeyMessage |
| `SessionBuilder` | processPreKeyBundle |
| `SessionRecord` | serialize, deserialize |
| `ProtocolAddress` | new, name, deviceId |
| `SignalMessage` | deserialize, serialize, body, counter, pqRatchet, verifyMac |
| `PreKeySignalMessage` | deserialize, serialize, message, preKeyId, signedPreKeyId, kyberPreKeyId, kyberCiphertext, baseKey, identityKey, registrationId |
| `DecryptionErrorMessage` | forOriginalMessage, extractFromSerializedContent, timestamp, deviceId, ratchetKey |
| `PlaintextContent` | fromDecryptionErrorMessage, deserialize, serialize, body |

Message types are **parsed, not authenticated** — `deserialize` validates
structure only. See [SECURITY.md](SECURITY.md#message-inspection-is-not-authentication).

#### Groups

| Class | Key Methods |
|-------|-------------|
| `GroupCipher` | createDistributionMessage, processDistributionMessage, encrypt, decrypt |
| `SenderKeyMessage` | deserialize, serialize, distributionId, chainId, iteration, ciphertext, verifySignature |
| `SenderKeyDistributionMessage` | deserialize, serialize, distributionId, chainId, iteration, signingKey |

#### Sealed Sender

| Class / Function | Key Methods |
|-------|-------------|
| `SealedSenderCipher` | encrypt, decrypt |
| `UnidentifiedSenderMessageContent` | *(constructor)*, deserialize, serialize, messageType, senderCertificate, contents, contentHint, groupId |
| `ContentHint` | none, resendable, implicit, fromValue |
| `sealedSenderEncryptFromUsmcWithCallbacks` | seal a USMC you built yourself |
| `sealedSenderDecryptToUsmcWithCallbacks` | unseal to the envelope without decrypting the body |
| `sealedSenderMultiRecipientEncryptWithCallbacks` | one Sealed Sender v2 message for many recipients |
| `sealedSenderV2ParseSentMessage` | fan a v2 message out per recipient |
| `createSenderCertificate` / `validateSenderCertificate` / `createServerCertificate` | certificate helpers (free functions, not classes) |

#### Crypto

| Class / Function | Key Methods |
|-------|-------------|
| `hkdfDerive` | HKDF-SHA256 key derivation *(free function)* |
| `Aes256GcmSiv` | encrypt, decrypt |
| `Fingerprint` | displayString, scannableEncoding |
| `fingerprintCompare` | compare two scannable encodings *(free function)* |

#### Stores

| Interface | In-Memory Implementation | Purpose |
|-----------|-------------------------|---------|
| `SessionStore` | `InMemorySessionStore` | Session state persistence |
| `IdentityKeyStore` | `InMemoryIdentityKeyStore` | Identity key management |
| `PreKeyStore` | `InMemoryPreKeyStore` | One-time pre-keys |
| `SignedPreKeyStore` | `InMemorySignedPreKeyStore` | Signed pre-keys |
| `KyberPreKeyStore` | `InMemoryKyberPreKeyStore` | Post-quantum pre-keys |
| `SenderKeyStore` | `InMemorySenderKeyStore` | Group messaging keys |

### Not Implemented

| Category | Reason |
|----------|--------|
| zkgroup | Server-side verification, not needed for basic messaging |
| Registration | Account registration service |
| Backup | Message backup and restore |
| SVR | Secure Value Recovery for PIN-based backup |
| Call Links | Call link credentials |
| Connection Manager | Network connection handling |
| HSM Enclave | Hardware security module communication |
| CDSI | Contact Discovery Service |

</details>

## Installation

Add to your `pubspec.yaml`:

```yaml
dependencies:
  libsignal: ^x.x.x
```

Native libraries are downloaded automatically during build via Dart build hooks.

**No Rust required** for end users - precompiled binaries are downloaded from GitHub Releases (the build hook verifies each download's SHA256 and fails closed if it can't). Developers can instead build from source with `make build`; the hook then picks up the local `rust/target/release/` build automatically, and refuses one that `make build` did not stamp with the current crate version.

### Web Support

For web builds, WASM files are automatically downloaded to `web/pkg/` during the build process.

**Manual setup** (if automatic download fails):
```bash
# In the libsignal package directory
make build-web
```

Then copy `rust/target/wasm32/` files to your app's `web/pkg/` directory.

## Quick Start

```dart
import 'package:libsignal/libsignal.dart';

void main() async {
  // Initialize the library
  await LibSignal.init();

  // Generate identity key pair
  final identity = IdentityKeyPair.generate();
  print('Identity public key: ${identity.publicKey.length} bytes');

  // Clean up when done
  LibSignal.cleanup();
}
```

## API Reference

### Key Types

```dart
import 'package:libsignal/libsignal.dart';

// Identity Key Pair (long-term identity)
final identity = IdentityKeyPair.generate();
print('Public key length: ${identity.publicKey.length}');

// Pre-Key (one-time key for X3DH)
final preKeyPrivate = PrivateKey.generate();
final preKeyPublic = preKeyPrivate.getPublicKey();
final preKey = PreKeyRecord(
  id: 1,
  publicKey: preKeyPublic,
  privateKey: preKeyPrivate,
);

// Signed Pre-Key
final signedPreKeyPrivate = PrivateKey.generate();
final signedPreKeyPublic = signedPreKeyPrivate.getPublicKey();
final signature = identity.sign(message: signedPreKeyPublic.serialize().toList());
final signedPreKey = SignedPreKeyRecord(
  id: 1,
  timestamp: BigInt.from(DateTime.now().millisecondsSinceEpoch),
  publicKey: signedPreKeyPublic,
  privateKey: signedPreKeyPrivate,
  signature: signature.toList(),
);

// Kyber Pre-Key (post-quantum key exchange)
final kyberKeyPair = KyberKeyPair.generate();
final kyberSignature = identity.sign(
  message: kyberKeyPair.getPublicKey().serialize().toList(),
);
final kyberPreKey = KyberPreKeyRecord.create(
  id: 1,
  timestamp: BigInt.from(DateTime.now().millisecondsSinceEpoch),
  keyPair: kyberKeyPair,
  signature: kyberSignature.toList(),
);
```

### Session Encryption (Double Ratchet)

```dart
import 'package:libsignal/libsignal.dart';

// Create stores
final sessionStore = InMemorySessionStore();
final identityStore = InMemoryIdentityKeyStore(identity, registrationId);
final preKeyStore = InMemoryPreKeyStore();
final signedPreKeyStore = InMemorySignedPreKeyStore();
final kyberPreKeyStore = InMemoryKyberPreKeyStore();

// Build session from pre-key bundle
final builder = SessionBuilder(
  localAddress: myAddress,
  sessionStore: sessionStore,
  identityKeyStore: identityStore,
);
await builder.processPreKeyBundle(recipientAddress, preKeyBundle);

// Encrypt messages
final cipher = SessionCipher(
  localAddress: myAddress,
  sessionStore: sessionStore,
  identityKeyStore: identityStore,
  preKeyStore: preKeyStore,
  signedPreKeyStore: signedPreKeyStore,
  kyberPreKeyStore: kyberPreKeyStore,
);
final encrypted = await cipher.encrypt(recipientAddress, plaintext);

// Decrypt messages
final decrypted = await cipher.decrypt(senderAddress, ciphertext);
```

### Sealed Sender (Anonymous Messaging)

```dart
import 'package:libsignal/libsignal.dart';

// Create sealed sender cipher
final sealedCipher = SealedSenderCipher(
  localAddress: myAddress,
  sessionStore: sessionStore,
  identityKeyStore: identityStore,
  preKeyStore: preKeyStore,
  signedPreKeyStore: signedPreKeyStore,
  kyberPreKeyStore: kyberPreKeyStore,
);

// Encrypt with sealed sender (server won't know who sent it)
final sealed = await sealedCipher.encrypt(
  recipientAddress: recipientAddress,
  plaintext: plaintext,
  senderCertificate: senderCertBytes,
);

// Recipient decrypts and learns sender identity
final result = await recipientCipher.decrypt(
  ciphertext: sealed,
  trustRoot: trustRootBytes,
  timestamp: DateTime.now().millisecondsSinceEpoch,
);
print('Message from: ${result.senderAddress.name()}');
```

### Group Messaging (SenderKey)

```dart
import 'package:libsignal/libsignal.dart';

// Create group session
final groupSession = GroupSession(
  senderKeyStore: InMemorySenderKeyStore(),
);

// Create distribution message (send to all group members)
final distributionMessage = await groupSession.createDistributionMessage(
  sender: myAddress,
  distributionId: groupId,
);

// Encrypt for group
final groupCiphertext = await groupSession.encrypt(
  sender: myAddress,
  distributionId: groupId,
  plaintext: message,
);

// Decrypt group message
final plaintext = await groupSession.decrypt(
  sender: senderAddress,
  distributionId: groupId,
  ciphertext: groupCiphertext,
);
```

### Error Handling

A call that fails in the native layer throws a `LibSignalException`. Act on its
`code`, a `LibSignalErrorCode`, which changes only in a major release. Its
`message` explains the failure for a log, in libsignal's wording where
libsignal raised it, and can change in any release.

```dart
try {
  final plaintext = await cipher.decrypt(senderAddress, ciphertext);
  handle(plaintext);
} on LibSignalException catch (e) {
  switch (e.code) {
    case LibSignalErrorCode.duplicatedMessage:
      break; // decrypted before: nothing to do
    case LibSignalErrorCode.untrustedIdentity:
      // A key other than the one you trust for senderAddress. Not proof that
      // the contact changed keys; see below.
      flagIdentityForReview(senderAddress);
    default:
      logUndecryptable(senderAddress, e); // and drop the message
  }
}
```

`handle`, `flagIdentityForReview` and `logUndecryptable` stand for your own
code.

- **A failed decrypt proves nothing about the sender.** Most codes a decrypt
  call returns are decided before anything in the message is authenticated, so
  anyone who can deliver bytes to you can cause them: `invalidMessage`,
  `protobufError`, `invalidKey`, the version codes, `duplicatedMessage`,
  `sessionNotFound`, `invalidKeyIdentifier`, `invalidSignature` on a group
  message, `untrustedIdentity` on a pre-key message and, in sealed sender,
  `verificationFailure`. Drop the message. Do not reset, archive or rebuild a
  session because of it, and limit how often anything you send back in
  response, such as a request to resend, can be triggered.
- **The version codes describe a byte anyone can set.** Show such a message as
  one that could not be decrypted, not as a statement about the sender's app.
- **`untrustedIdentity` is a claim, not a proof.** It means a key other than the
  one stored for that address was presented. On a pre-key message that key comes
  from the message itself and is compared before the message is authenticated.
  Tell the user the safety number may have changed, and save the new key only
  after they have compared safety numbers; never on your own.
- **Codes change only in a major release.** A `switch` that lists every code
  keeps compiling through minor and patch releases. Use `default` for the
  codes you leave out, and leave it out when you list them all; the analyzer
  reports it as unreachable then.
- **`toString()` is `LibSignalException(<code>): <message>`.** A check such as
  `e.toString().contains(...)`, written against the `String` these calls threw
  before, still finds the message part, but it now sees the code name as well:
  `contains('duplicate')` matches every `duplicatedMessage`. Move such checks
  to `code`.
- **Not every failure is a `LibSignalException`.**
  - A store callback of yours that throws cannot be reported through it,
    because the store interfaces cannot return an error across the bridge, so
    the call panics. Every call that takes store callbacks is asynchronous: on
    native platforms it fails with `flutter_rust_bridge`'s `PanicException`,
    and on the web it never completes. A store callback must not throw on the
    web.
  - Any other panic in the native code is a `PanicException` too, except in an
    asynchronous call on the web, which never completes.
  - A call on an object after its `dispose()` throws `flutter_rust_bridge`'s
    `DroppableDisposedException`. flutter_rust_bridge does not export that
    type; catch it as `FrbException`.
  - Checks that run in Dart before the native call throw `ArgumentError` or
    `StateError`, as before.

  `FrbException` and `PanicException` come from
  `package:flutter_rust_bridge/flutter_rust_bridge.dart`; this package does not
  re-export them.
- **`message` can contain a protocol address.** `untrustedIdentity`, for one,
  names the `name.deviceId` it was raised for, so log it as you would log the
  address itself.

## Resource Management

### Basic Usage

```dart
final identity = IdentityKeyPair.generate();
// Use identity...
// FRB handles cleanup automatically via finalizers
```

### Performance Optimization

For better performance, initialize once at app start:

```dart
void main() async {
  await LibSignal.init(); // Recommended at app startup
  runApp(MyApp());
}
```

## Security Notes

**Key Features:**
- **Signal Protocol** - Battle-tested encryption used by Signal, WhatsApp, and others
- **Perfect Forward Secrecy** - Past messages stay secure even if keys are compromised
- **Kyber Support** - Post-quantum key exchange for future-proof security
- **Rust Implementation** - All cryptographic operations run in Rust (libsignal-protocol) with constant-time implementations

**Best Practices:**
- Keep the library updated to the latest version
- Make store writes durable before sending a ciphertext or acting on a plaintext, and serialize cipher calls per address — see [Durability and serialization](#durability-and-serialization-read-before-writing-a-store)
- Use UTC timestamps for certificate validation to avoid timezone issues
- Let the library handle cryptographic comparisons — avoid comparing secrets in Dart code
- Use `SecureBytes.wrap()` or `zeroize()` for sensitive data (serialized keys, shared secrets) — see [SECURITY.md](SECURITY.md)

## Stores

Signal Protocol requires persistent storage for session state (Double Ratchet). This library provides store interfaces and in-memory implementations.

### In-Memory Stores (Testing Only)

```dart
final sessionStore = InMemorySessionStore();
final identityStore = InMemoryIdentityKeyStore(identity, registrationId);
final preKeyStore = InMemoryPreKeyStore();
final signedPreKeyStore = InMemorySignedPreKeyStore();
final kyberPreKeyStore = InMemoryKyberPreKeyStore();
final senderKeyStore = InMemorySenderKeyStore();
```

> **Warning:** In-memory stores lose all data on app restart — for the Double
> Ratchet that is a full rollback, which is why they must not carry real
> conversations. Use only for:
> - Unit tests
> - Development/debugging
> - Demo applications

### Production Requirements

For production apps, implement the store interfaces with secure storage:

| Store | Purpose | Security Level |
|-------|---------|----------------|
| `SessionStore` | Encrypted session state | High (contains key material) |
| `IdentityKeyStore` | Identity keys | Critical (long-term secrets) |
| `PreKeyStore` | One-time pre-keys | High |
| `SignedPreKeyStore` | Signed pre-keys | High |
| `KyberPreKeyStore` | Post-quantum pre-keys | High |
| `SenderKeyStore` | Group messaging keys | High |

#### Durability and serialization (read before writing a store)

Storing the state securely is only half the job. libsignal derives message keys
deterministically from the stored session, and the Double Ratchet has no
per-message random nonce guard, so a write that is **lost** (crash, unflushed
buffer) or **rolled back** (restored backup, cloned image) makes the next send
reuse a message key and IV it has already used — which costs confidentiality,
forward secrecy and replay protection for the affected messages (see
[SECURITY.md](SECURITY.md#store-durability-write-ordering-and-rollback) for
exactly what breaks). Two requirements follow:

1. **Durable before release.** A store write must be on stable storage before the
   operation's output is released — before a ciphertext is sent, before a
   plaintext is acted on. The library always awaits your store callbacks before
   returning that output, so either make the write durable inside the callback
   (`fsync`, SQLite `synchronous = FULL`) or wrap the whole `encrypt`/`decrypt`
   call in a transaction you commit before sending. Deletes and pre-key
   consumption (`removePreKey`, `markKyberPreKeyUsed`) count as writes.
2. **Serialize per address.** Never run two operations for one remote address
   concurrently: `load → ratchet → store` is a critical section that spans the
   whole cipher call, so a lock *inside* the store does not protect it.

```dart
// Serialize at the call site, one lock per address
final ciphertext = await locks
    .putIfAbsent('${bob.name()}:${bob.deviceId()}', Lock.new)
    .synchronized(() => cipher.encrypt(bob, body));
```

[`SECURITY.md`](SECURITY.md#store-durability-write-ordering-and-rollback) has the
full contract, including rollback mitigation and the platform limits of `fsync`
and of durability on the web.
[`example_cli/lib/stores/durable_file_stores.dart`](https://github.com/djx-y-z/libsignal_dart/blob/main/example_cli/lib/stores/durable_file_stores.dart)
in the repository is a copyable reference implementation of all six stores, and
its [demo](https://github.com/djx-y-z/libsignal_dart/blob/main/example_cli/lib/demos/durable_store_demo.dart)
continues a conversation after closing and reopening the stores.

## Known Limitations

### Web: `flutter build web --wasm` (dart2wasm) is not supported

This package works with the standard `flutter build web` (dart2js) target. It does **not** currently work when the host app is compiled with `flutter build web --wasm` / `flutter run -d chrome --wasm` (dart2wasm). Calls to the Rust side fail with:

```
Type 'JSValue' is not a subtype of type 'List<dynamic>' in type cast
```

This is an upstream limitation in [`flutter_rust_bridge`](https://github.com/fzyzcjy/flutter_rust_bridge) — its generated Dart decoders rely on implicit JS-array casts that work on dart2js but fail under dart2wasm. The pattern is hardcoded in FRB's codegen templates, so it affects every FRB-based Dart package, not just this one. Tracking upstream: [flutter_rust_bridge#2575](https://github.com/fzyzcjy/flutter_rust_bridge/issues/2575).

| Command | Status |
|---------|--------|
| `flutter run -d chrome` | Works (dart2js) |
| `flutter build web` | Works (dart2js) |
| `flutter run -d chrome --wasm` | Not supported (dart2wasm) |
| `flutter build web --wasm` | Not supported (dart2wasm) |

The Rust core of libsignal ships as a `.wasm` module in both modes — `--wasm` only changes what the *Dart* code compiles to. Crypto performance and functionality are equivalent.

### Web: on Flutter 3.38 to 3.41, `flutter run -d chrome` can skip the build hook and leave `web/pkg/` empty

The build hook provisions the WASM module into your app's `web/pkg/` directory.
`flutter build web` always reaches it. On Flutter 3.38 to 3.41, `flutter run -d chrome`
reaches it only while Flutter's build system considers its `dart_build` target out of
date — and that target's cache key does **not** include the target platform. A debug
`flutter run` keys its build directory on the engine revision, the entrypoint, the build
mode and the output path alone, so a debug run for *another* platform (`flutter run -d
macos`, say) leaves behind a `dart_build` stamp naming its own dependencies; the next
`flutter run -d chrome` finds every one of them unchanged, logs `Skipping target:
dart_build`, and never invokes the hook. From Flutter 3.44 on, `flutter run` runs build
hooks for each target platform with a cache of their own, outside that stamp, so a run
for another platform no longer makes the web run skip them.

With `web/pkg/` not provisioned, `init()` throws a `StateError` that names the missing
`pkg/libsignal_frb.js`. It checks for the module before handing it to
flutter_rust_bridge's loader, which loads `pkg/libsignal_frb.js` through a `<script>` tag and
waits for its `load` event with no error path or timeout: a missing module — a 404, or,
under `flutter run`, the app's own HTML page served in its place with a 200 — would leave
the call pending with nothing reported to Dart.

The hook cannot defend against this — the skip happens above `hooks_runner`, so nothing
the hook declares as a dependency is ever read. Any one of these unblocks it, and
`flutter run -d chrome` serves `web/pkg/` normally afterwards:

```bash
flutter build web                 # provisions web/pkg/ through the same hook
rm -f build/*/dart_build.stamp    # drop the stale stamp, then run again
flutter clean                     # the blunt version of the same thing
```

<<<<<<< before updating
## Building from Source

### For End Users
=======
### Web: in a pub workspace, or with libsignal only through another package, name the app

Unless told otherwise, the build hook copies the WASM module into the `web/pkg/` of the
project being built — the directory holding the build's `.dart_tool/` — if it has a `web/`
directory and its `pubspec.yaml` names `libsignal`. It never looks above that directory. In a
pub workspace that directory is the workspace's root, and an app that gets `libsignal` through
another package does not name it, so in both cases the app being built is not found: the
build succeeds, its `web/pkg/` stays empty, and it fails at `init()`. (A workspace root
that is itself a web app naming `libsignal` gets the module instead.) When nothing is found
the build prints a message saying so, but only in a build that runs the hook — one
answered from the hook runner's cache prints nothing — which is why the `StateError` says
it too.

Name the app instead, in the `pubspec.yaml` at the root of the workspace (outside a
workspace, the app's own). Flutter reads user-defines from that file only: a define in a
workspace member's `pubspec.yaml` never reaches the hook.

```yaml
hooks:
  user_defines:
    libsignal:
      web_app_root: apps/my_app/   # relative to this pubspec.yaml, or absolute
```

- The directory must hold a `pubspec.yaml` and a `web/` directory, or the build stops with
  an error and writes nothing.
- A `#`, `?` or `%` in the path is refused: the hooks package reads the value as a URI, and
  each of them would change which directory it names.
- **One app per workspace.** The hook runs once for all the apps of a workspace, so a define
  names one: building another app of the same workspace fills the named app's `web/pkg/`
  and leaves its own empty, without a word.
- Measured with `flutter build web` on Flutter 3.38.4 and 3.50.1; not measured under
  `flutter run`.

## Development
>>>>>>> after updating

**No setup required!** Precompiled native libraries are downloaded automatically from GitHub Releases during `flutter build`.

### For Contributors / Source Builds

If you want to build from source (or precompiled binaries are not available):

- [Flutter](https://flutter.dev/) 3.38+
- [FVM](https://fvm.app/) (optional, for version management)
- **Rust toolchain**:
  - [rustup](https://rustup.rs/) - Rust toolchain installer
  - `cargo` - Rust package manager (installed with rustup)
- **protoc** - Protocol Buffers compiler:
  - macOS: `brew install protobuf`
  - Ubuntu/Debian: `apt-get install protobuf-compiler`
  - Windows: [Download from GitHub](https://github.com/protocolbuffers/protobuf/releases)

### Setup

```bash
# Clone the repository
git clone https://github.com/djx-y-z/libsignal_dart.git
cd libsignal_dart

# Install FVM and dependencies
make setup

# Run tests
make test
```

### Available Commands

```bash
# Setup
make setup              # Install all required tools (Rust check, FVM, protoc, cargo-audit)
make setup-fvm          # Install FVM and project Flutter version only
make setup-protoc       # Install protoc (Protocol Buffers compiler)
make setup-rust-tools   # Install Rust tools (cargo-audit, flutter_rust_bridge_codegen)
make setup-web          # Install wasm-pack for web builds (optional)
make setup-android      # Install cargo-ndk for Android builds (optional)

# Development
make codegen            # Regenerate Flutter Rust Bridge bindings
make build              # Build Rust library locally (native)
make build-android      # Build for Android (requires cargo-ndk + NDK)
make build-ios          # Build for iOS: device and both simulators (requires Xcode)
make build-web          # Build WASM for web (requires wasm-pack)

# CI / Version Management
make check-new-libsignal-version  # Check for new upstream libsignal version
make check-template-updates       # Check for new copier template version
make rust-update        # Re-resolve rust/Cargo.lock for rust/Cargo.toml (cargo update --workspace)
make update-changelog   # Update CHANGELOG.md with AI (requires AI_MODELS + a key)

# Quality Assurance
make test               # Run tests
make coverage           # Run tests with coverage report
make analyze            # Run static analysis
make rust-audit         # Check Rust dependencies for vulnerabilities
make rust-check         # Quick Rust type check (updates Cargo.lock)
make format             # Format Dart code
make format-check       # Check Dart code formatting
make doc                # Generate API documentation

# Utilities
make get                # Get dependencies
make clean              # Clean build artifacts
make help               # Show all commands
```

The CI automatically checks for new libsignal releases daily and creates PRs with:
- The new tag in `rust/Cargo.toml`, the README badge, `CLAUDE.md` and
  `.copier-answers.yml`
- Updated `Cargo.lock` and `THIRD_PARTY_NOTICES.txt` (if successful)
- Regenerated FRB bindings (if successful)
- The minimum Rust version, raised when a crate of the new graph declares a
  higher one (`make check-msrv`)
- An `update-evidence` artifact with what upstream changed: the release notes,
  the range and its patches, the lockfile diff, and the range of every other
  git dependency that moved (`make update-evidence`)
- AI-generated CHANGELOG entry, when `AI_MODELS` names a model with a key
  (see CONTRIBUTING); otherwise the pull request is labelled `changelog-needed`
- A verdict on whether the update could be merged unread, and if not, why
  not — a report only; nothing merges on it

It also checks for copier template updates daily. When one is found it applies
it with `copier update` and opens a pull request carrying the result — a draft
when copier could not merge something, or when the update failed to record the
new version in `.copier-answers.yml`.

## Architecture

```
┌─────────────────────────────────────────────┐
│     libsignal-protocol (Rust crate)         │  ← Core implementation
├─────────────────────────────────────────────┤
│       rust/src/api/*.rs (Rust wrappers)     │  ← FRB-annotated functions
├─────────────────────────────────────────────┤
│      lib/src/rust/*.dart (FRB generated)    │  ← Auto-generated Dart API
├─────────────────────────────────────────────┤
│           lib/src/stores/*.dart             │  ← Store interfaces
└─────────────────────────────────────────────┘
```

## Acknowledgements

This library would not be possible without [libsignal](https://github.com/signalapp/libsignal) by [Signal](https://signal.org/), which provides the underlying Rust implementation of the Signal Protocol.

## License

This project is licensed under the AGPL-3.0 License with an app store exception - see the [LICENSE](LICENSE) file for details.

As additional permission under section 7, you are allowed to distribute the
software through an app store, even if that store has restrictive terms and
conditions that are incompatible with the AGPL, provided that the source is
also available under the AGPL with or without this permission through a
channel without those restrictive terms and conditions. See
[LICENSE.appstore](LICENSE.appstore) for the full permission and its scope.

The bundled libsignal library is also licensed under AGPL-3.0 - see [LICENSE.libsignal](LICENSE.libsignal) for the Signal license. **Note:** the app store permission above covers only the code in this repository; it does not extend to Signal's `libsignal` contained in the precompiled binaries (an equivalent upstream permission is tracked in [signalapp/libsignal#684](https://github.com/signalapp/libsignal/issues/684)).

### Third-party notices

The prebuilt native library is statically linked against its Rust dependency
tree: Signal's own crates under AGPL-3.0 (see the note above and
[LICENSE.libsignal](LICENSE.libsignal)), everything else under MIT,
Apache-2.0, BSD, ISC and similar. Those licenses require their notices to
travel with any binary distribution — including an application that embeds the
library — and Flutter's `LicenseRegistry` does not cover them, because it
aggregates `LICENSE` files of pub packages and Rust crates are not pub
packages.

[`THIRD_PARTY_NOTICES.txt`](THIRD_PARTY_NOTICES.txt) ships at the root of this
package and inside every native release archive. It is generated from the
resolved dependency graph across all released targets — build edges included,
because that is how vendored native code reaches the binary: a `*-src` crate
carrying C sources is a build-dependency of its `*-sys` wrapper — and CI
verifies it stays in sync with `Cargo.lock`. Where a crate ships no licence
file of its own, the canonical text of the licence it declares is supplied in
its place, so the file delivers the licences and not just their names.

Regenerate it with `make third-party-notices` after a dependency change;
`make rust-update` already does that for you.

The file is deliberately **not** declared under `flutter: assets:` — a
package-declared asset is bundled into every consuming application whether or
not it is used, and most applications never display these notices. To surface
them at runtime, copy the file into your own assets and register it:

```yaml
# your app's pubspec.yaml
flutter:
  assets:
    - assets/THIRD_PARTY_NOTICES.txt
```

```dart
LicenseRegistry.addLicense(() async* {
  final text = await rootBundle.loadString('assets/THIRD_PARTY_NOTICES.txt');
  yield LicenseEntryWithLineBreaks(const ['libsignal'], text);
});
```

## Related Projects

- [libsignal](https://github.com/signalapp/libsignal) - The underlying Rust library
- [Signal](https://signal.org/) - The Signal project
- [Signal Protocol Specification](https://signal.org/docs/) - Protocol documentation

## Contributing

Contributions are welcome! Please read our [Contributing Guidelines](CONTRIBUTING.md) before submitting issues or pull requests.

For major changes, please open an issue first to discuss what you would like to change.
