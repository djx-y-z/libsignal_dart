# Security

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

### How to Report

Use [GitHub Security Advisories](https://github.com/djx-y-z/libsignal_dart/security/advisories/new) to report vulnerabilities privately, so the risk can be assessed and a fix prepared before public disclosure. It opens a draft advisory only the maintainers
can see, and it is the one channel that needs no contact details published
anywhere.

Please include:

- A description of the vulnerability
- Steps to reproduce
- Potential impact
- A suggested fix (if any)

### Response Timeline

- **Acknowledgment**: within 48 hours
- **Initial assessment**: within 7 days
- **Fix timeline**: depends on severity, typically 30–90 days

### Coordinated Disclosure

We follow coordinated disclosure. Once a fix is available we will (1) release a patched version, (2) publish a security advisory, and (3) credit the reporter unless anonymity is requested.

## Security Scope

### In Scope

This package provides Dart bindings to [libsignal](https://github.com/signalapp/libsignal) via Flutter Rust Bridge. The security scope covers:

- **Memory safety** of the FRB wrapper and the hand-written Rust in `rust/src/api/`
- **Correct API usage** of the underlying libsignal primitives (session handling, identity-trust enforcement, key management)
- **Secret handling** across the FFI boundary (deterministic `dispose()`, `zeroize()`, keeping secrets in Rust where possible)
- **Supply-chain integrity** of the prebuilt native binaries (build pipeline, fail-closed download verification, release/tag protections)

### Out of Scope

The cryptography itself is implemented and maintained by the upstream **libsignal** project (Signal Foundation):

- The Signal Protocol / Double Ratchet / X3DH / PQXDH algorithm implementations
- Constant-time / side-channel resistance of the cryptographic code
- Cryptographic protocol design and proofs

Report vulnerabilities in the underlying protocol or cryptography to the [libsignal project](https://github.com/signalapp/libsignal/security).

### Threat Model Limitations

This library inherits libsignal's threat model. Out of scope:

- **Physical side-channels** (power analysis, electromagnetic emissions)
- **Fault injection** (Rowhammer, voltage/clock glitching)
- **Hardware vulnerabilities**
- **Compromised host** — an OS/runtime/memory an attacker controls; secrets that cross into Dart's GC heap cannot be reliably erased (see [A: Memory Safety](#a-memory-safety-rust-handled))

## Architecture Overview

This library uses **Flutter Rust Bridge (FRB)** with the **libsignal-protocol** Rust crate.

**Key security properties:**

- **Memory safety** is handled by Rust's ownership system
- **Cryptographic operations** are implemented in libsignal-protocol (Signal's official Rust implementation)
- **No manual memory management** in Dart - FRB handles all cleanup automatically
- **No `dispose()` calls needed for correctness** - Rust drops resources when the
  owning Dart object is garbage-collected. Cleanup timing is *not* deterministic,
  so security-critical code holding secrets should still dispose explicitly
  (see [A: Memory Safety](#a-memory-safety-rust-handled))

## Security Considerations

### A: Memory Safety (Rust-handled)

With FRB, memory management is handled automatically:

```dart
// FRB Architecture - no cleanup needed
final privateKey = PrivateKey.generate();
final signature = privateKey.sign(message: data);
// privateKey is automatically cleaned up when no longer referenced
```

Rust's ownership system ensures:
- No use-after-free
- No double-free
- No memory leaks

#### Cleanup timing and secret material

An opaque handle (`PrivateKey`, `KyberSecretKey`, `SessionRecord`, …) keeps its
Rust value — including any secret key material — alive in **native memory** until
the underlying `Arc` is dropped, which only happens when Dart's garbage collector
eventually reclaims the Dart object via its `NativeFinalizer`. **GC timing is
non-deterministic**: the secret can linger in native memory from milliseconds to
minutes after your last use.

For ordinary use this is fine — the statement "no `dispose()` calls needed" is
correct for *correctness* and leak-freedom. But when you are building a secure
messenger on top of this library, minimise the window in which secrets are
resident:

```dart
final privateKey = PrivateKey.generate();
try {
  final signature = privateKey.sign(message: data);
  // ...
} finally {
  privateKey.dispose(); // frees the native allocation now, not at GC time
}
```

`dispose()` (from FRB's `RustOpaqueInterface`) is available on every opaque type
and forces the drop deterministically instead of waiting for the GC. After
`dispose()` the handle must not be used again (`isDisposed` becomes `true`).

Note what `dispose()` does and does not guarantee. It **bounds how long the
secret is resident and reachable** by returning the native allocation to the
allocator immediately rather than at an unpredictable GC point — a real
reduction in exposure. It does **not** actively wipe those bytes: libsignal's
extractable key types are not zeroized on drop (`PrivateKey` is `Copy`, so it
cannot have a `Drop` impl at all; the Kyber `SecretKey` holds a plain boxed
buffer with no `ZeroizeOnDrop`), so the freed memory is reclaimed unwiped and
lingers until the allocator reuses it. Prompt `dispose()` therefore shrinks the
window but is not erasure. This matters most for the secret-bearing types
(`PrivateKey`, `KyberSecretKey`, key pairs, and the record types that embed
them) and for any copies made via `cloneKey()` — each copy holds its own native
secret. The strongest protection is to not extract secrets into Dart in the
first place (keep them behind opaque handles).

### B: Timing Attack Prevention

Cryptographic operations happen in Rust: in libsignal-protocol, and — for `hkdfDerive` and `Aes256GcmSiv` — in the RustCrypto `hkdf` and `aes-gcm-siv` crates, all of which use constant-time implementations internally. The one comparison of secret values this package makes itself, the pairing check in `KyberKeyPair.fromKeys`, goes through `subtle`'s constant-time equality.

**Best practice:** Avoid comparing cryptographic data in Dart code. Let the library handle it:

```dart
// CORRECT - let Rust handle cryptographic verification
final isValid = publicKey.verify(message: data, signature: sig);

// CORRECT - compare public keys using library methods
final keysMatch = key1.compare(other: key2) == 0;

// AVOID - comparing serialized cryptographic data in Dart. An element-wise
// loop is not constant-time, and `==` on two Uint8Lists compares identity,
// not content — this one is false even for equal keys.
if (key1.serialize() == key2.serialize()) { ... }
```

If you must compare secret bytes in Dart, do it without an early exit. `package:crypto`'s `Digest` does exactly that in its `==`, so `Digest(a) == Digest(b)` compares two equal-length lists in constant time.

### C: Timestamps

Every timestamp the library takes or returns is a number of milliseconds since
the Unix epoch, and `millisecondsSinceEpoch` is that number for a local
`DateTime` and a UTC one alike:

```dart
final now = BigInt.from(DateTime.now().millisecondsSinceEpoch);
```

A date you write out is different: `DateTime(2027, 1, 1)` is midnight in the
device's time zone. Write an expiration as `DateTime.utc(2027, 1, 1)`.

The `timestamp` you pass when you validate a sender certificate or decrypt a
sealed-sender message is the only clock its expiration is checked against, so a
device whose clock is wrong accepts an expired certificate or refuses a valid
one.

### D: Store Security

Stores persist sensitive cryptographic state. For production:

```dart
// WRONG - testing only, data lost on restart
final sessionStore = InMemorySessionStore();

// CORRECT - production stores persist securely
final sessionStore = SecureSqliteSessionStore();  // Implement yourself
```

**Store security requirements:**

1. **SessionStore** - Persist session records (Double Ratchet state)
2. **IdentityKeyStore** - Store identity keys in secure storage (e.g., flutter_secure_storage)
3. **PreKeyStore** - One-time keys, consumed after use
4. **SignedPreKeyStore** - Rotate periodically (e.g., weekly)
5. **KyberPreKeyStore** - Post-quantum keys
6. **SenderKeyStore** - Group session keys

Confidentiality of the stored data is only half of it: because message keys are
derived deterministically, a write that is lost or rolled back causes key reuse.
[Store Durability, Write Ordering and Rollback](#store-durability-write-ordering-and-rollback)
states the contract your implementations must satisfy — read it before writing a
production store.

Encrypting what you store is your responsibility too — the library holds no key
to do it for you.
[Store Confidentiality at Rest](#store-confidentiality-at-rest-the-sealed-store-pattern)
gives the pattern, the rules that make it safe rather than merely encrypted, and
where the key can come from on each platform.

### E: Key Material Handling

Never expose key material in logs or errors:

```dart
// WRONG - exposes key material
print('Generated key: ${privateKey.serialize()}');
throw Exception('Failed with key: $keyBytes');

// CORRECT - no key material in logs
print('Generated new private key');
throw Exception('Key operation failed');
```

### F: Certificate Validation

Always validate certificates before use. `validateSenderCertificate` never
returns `false`: a certificate that is expired, not signed by the trust root or
by its server certificate, revoked, or naming an unknown server certificate
throws a `LibSignalException` whose `code` is
`LibSignalErrorCode.verificationFailure`, and bytes that do not parse as a
certificate or a public key throw with another code. Treat every exception as
"not valid":

```dart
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

The sealed-sender decrypt functions run the same check themselves and report a
failure with the same code. That code says nothing about who sent the
envelope: the certificate inside is chosen by whoever sealed it, and anyone who
knows your public identity key can seal one that fails here. Treat it like any
other rejected message: log it, and never let it change your configuration,
such as the trust root or the clock, or make you fall back to unsealed sending.
Before the certificate is checked, an envelope can also fail as `invalidMessage`, `invalidKey`,
`protobufError` or `unrecognizedMessageVersion`; none of those identifies a
sender either.

### G: Input Validation

Device IDs and other inputs are validated in Rust, but Dart code should also validate:

```dart
// FRB validates in Rust, but Dart code can also check
if (deviceId < 1 || deviceId > 127) {
  throw ArgumentError('Device ID must be 1-127');
}
```

### H: Concurrency Safety

Hold a lock per address around the **whole** cipher call, at the call site. A
lock inside the store is not enough: two concurrent `encrypt` calls for one
address then still load the same session and derive the same message key.
[Serialize operations per address](#serialize-operations-per-address) has the
reasons, the code and the scope of the lock.

**Identity changes take the cipher locks too.** An identity is stored per
contact — the in-memory store keys it by name, as Signal's clients do — and
every encryption reads it when it starts and saves it again when it finishes.
Saving, replacing or removing a contact's identity while an encryption to one of
its devices is in flight therefore loses the change to that encryption's write.
Hold the locks of all the contact's devices around the change, or key the
cipher locks by contact rather than by device.

Thread-safety inside the store is still worth having (it protects the store's own
invariants), but it is the call-site lock that prevents key reuse. See
[Store Durability, Write Ordering and Rollback](#store-durability-write-ordering-and-rollback)
for the scope rules (`SessionCipher`, `SealedSenderCipher` and `SessionBuilder`
share one lock per address; group messaging locks per sender key).

### I: Initialization

Always initialize the library before use:

```dart
void main() async {
  await LibSignal.init();  // Initialize FRB runtime
  runApp(MyApp());
}
```

### J: Zeroing Sensitive Data

The library provides utilities for zeroing sensitive data in Dart.

#### SecureBytes wrapper (automatic zeroing)

```dart
// Wrap takes ownership - no extra copy
final secureData = SecureBytes.wrap(sensitiveBytes);
try {
  // ... use secureData.bytes ...
} finally {
  secureData.dispose(); // Immediate zeroing (recommended)
}

// Copy constructor - original NOT zeroed (caller responsible)
final secureCopy = SecureBytes(sensitiveBytes);
sensitiveBytes.zeroize(); // Zero the original yourself
```

#### Manual zeroing extension

```dart
final sensitiveList = Uint8List.fromList([...]);
try {
  // ... use sensitiveList ...
} finally {
  sensitiveList.zeroize(); // Zero all bytes
}
```

**Limitations:**
- Dart's garbage collector may copy data before zeroing
- These utilities provide defence-in-depth, not absolute security guarantees
- For critical secrets, prefer keeping them in Rust (opaque types)

## Code Review Security Checklist

When reviewing code changes, verify:

- [ ] No in-memory stores in production code
- [ ] No key material in logs or error messages
- [ ] Timestamps passed as `millisecondsSinceEpoch`, dates written with `DateTime.utc`
- [ ] Cryptographic comparisons done via library methods (not raw byte comparison)
- [ ] Certificates validated before use
- [ ] Store writes durable before the ciphertext is sent / the plaintext is acted on
- [ ] Cipher operations serialized per address (call-site lock, not a store-internal one)
- [ ] Deletes and pre-key consumption as durable as writes; no state rolled back on failure
- [ ] Store bound to a non-backed-up marker, restored copies reset instead of resumed
- [ ] `LibSignal.init()` called before any operations
- [ ] Sensitive data in Dart uses `SecureBytes` or `zeroize()` extension

## What's Handled by Rust/FRB

These concerns from the old C FFI architecture are now handled automatically:

| Old Concern | Now Handled By |
|-------------|----------------|
| FFI pointer management | Rust ownership |
| `dispose()` pattern | Rust drop semantics |
| Double-free prevention | Rust borrow checker |
| Buffer overflow prevention | Rust bounds checking |
| Use-after-free | Rust ownership |
| Memory zeroing (Rust-side only, partial) | this package's `zeroize` calls on the key material it receives — not libsignal's key objects |

> **Memory zeroing covers Rust memory only, and only part of it.** This
> package zeroizes the serialized key material it works on in Rust: the input to
> `deserialize`, the raw keys other calls take, and every secret a store callback
> returns (identity key pair, session, pre-key and sender-key records). It does
> so on every exit, an error included, and on native platforms a panic too, which
> is what a store callback that throws causes. Not wiped are:
>
> - **libsignal's own key objects**, when they are dropped (see
>   [Cleanup timing and secret material](#cleanup-timing-and-secret-material));
> - **the buffer a store callback's answer arrives in.** It belongs to
>   flutter_rust_bridge, which copies the bytes out and frees it as it is; this
>   package wipes the copy;
> - **anything a call held when it panicked on the web.** WebAssembly traps
>   instead of unwinding, so no destructor runs, and the bytes stay in the
>   module's memory until the page is reloaded.
>
> And whatever is wiped is wiped *inside Rust* only. As soon as a value crosses the
> FFI boundary into Dart — every `serialize()` / `private_key()` call returns a
> `Vec<u8>` that becomes a Dart `Uint8List` — those bytes live on the Dart GC
> heap, which is **never zeroed on collection** (freed blocks go back on the VM
> free-list unsanitized, and the copying scavenger duplicates live objects
> without wiping the from-space copy). On the Dart side, `SecureBytes` /
> `zeroize()` are **best-effort defence-in-depth, not a guarantee** (see
> [J: Zeroing Sensitive Data](#j-zeroing-sensitive-data)). For strong guarantees,
> keep secrets in Rust (opaque types) and avoid serializing them into Dart at all.

## Supply Chain Security

Native libraries are built from source in GitHub Actions and downloaded by the
build hook (`hook/build.dart`) from GitHub Releases at consumer build time. The
web's WASM module is not downloaded: it ships inside the package (see below).

- **Integrity (implemented):** every downloaded archive is verified against a
  SHA256 checksum published in the same release. Verification is **fail-closed** —
  if the checksums file cannot be fetched or lacks an entry for the archive, the
  build **aborts** rather than loading an unverified binary. Each download is
  tried six times first, with a minute of pauses in all. There is **no
  override**: the hook
  downloads only the release of its own crate version, and every such release
  publishes the file. The `LIBSIGNAL_ALLOW_UNVERIFIED_DOWNLOAD` the hook used to
  read never took effect: Dart's and Flutter's hook runners give a hook only a
  fixed list of environment variables. An override would have to be a pubspec
  user-define, and none is offered.
- **Authenticity (build provenance attestation):** the checksums file is served
  from the same release as the archive, so SHA256 alone does not defend against
  a release or maintainer-token compromise (an attacker who replaces the archive
  can also replace its checksum). To break that self-trust, every release
  archive is attested with [GitHub Artifact
  Attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations)
  (Sigstore, SLSA Build L2): CI signs a provenance statement proving each
  archive was built by this repository's tag-triggered `build-libsignal.yml`
  workflow from a specific commit. Verify any downloaded archive with the
  GitHub CLI:

  ```bash
  gh attestation verify libsignal_frb-<version>-<platform>.tar.gz \
    --repo djx-y-z/libsignal_dart \
    --source-ref refs/tags/libsignal_frb-<version> \
    --signer-workflow djx-y-z/libsignal_dart/.github/workflows/build-libsignal.yml
  ```

  `--repo` alone accepts an attestation that any workflow of the repository
  made, a branch's included; the other two hold it to the build of that
  version's tag.

  For fully offline verification, each release also attaches the Sigstore
  bundle as `libsignal_frb-<version>.sigstore.jsonl`:

  ```bash
  gh attestation trusted-root > trusted_root.jsonl   # once, from a trusted machine
  gh attestation verify libsignal_frb-<version>-<platform>.tar.gz \
    --repo djx-y-z/libsignal_dart \
    --source-ref refs/tags/libsignal_frb-<version> \
    --signer-workflow djx-y-z/libsignal_dart/.github/workflows/build-libsignal.yml \
    --bundle libsignal_frb-<version>.sigstore.jsonl \
    --custom-trusted-root trusted_root.jsonl
  ```

  The offline check keeps `--source-ref` and `--signer-workflow`: the bundle
  comes from the release too.

  **Known limitation:** verification of the native libraries is manual (the web
  module's is not, below): the build hook checks the SHA256 and no attestation.
  Checking one means X.509 path validation and transparency-log proofs. The Dart
  team's [`sigstore`](https://pub.dev/packages/sigstore) package has them, but in
  a native library of its own, which the hook would have to download and load
  before it could check ours.
- **The web's WASM module ships inside the package** (`wasm/`, a Flutter web
  asset), so a web build downloads nothing: what an app runs is what its
  `pubspec.lock` pins, by the published archive's SHA256. The module in that
  archive is the one the release workflow built and attested, checked three
  times. `make release` installs it only after comparing the release archive
  with its checksums file **and** verifying its build attestation (bound to the
  release tag and `build-libsignal.yml`, as above), and commits it with
  `web_module.json`, which records its SHA256. Every CI run checks that `wasm/`
  holds the files that manifest records and nothing else, and that they are the
  module released for the crate version the manifest names, attestation
  included, so a pull request that swaps the module — a binary diff nobody can
  review — has to change the manifest as well, which is text. And `publish.yml`
  checks that the tagged files are the attested release of the crate version
  being published, before the upload. Unlike a release asset, a published
  pub.dev version cannot be replaced.

### Load-time resolution is not re-verified

The checksum and attestation guarantees above cover the **download**. The file
that is actually `dlopen`ed is a *copy* the Dart SDK or flutter_tools placed
somewhere for the running toolchain, and `LibSignal.init()` searches for it.
Where it looks, in this order, depends on how the program was built:

| Program | Places |
|---|---|
| Run from its project: `dart run`, `dart test`, `flutter test`, a Flutter app in debug or profile mode | `.dart_tool/lib/`, `../lib/` relative to the executable, `build/native_assets/<os>/`, `rust/target/release/`, then the system's search by name |
| Shipped for a desktop: built with `dart build`, or a Flutter app in release mode | its own bundle: the executable's directory (Windows) or `lib/` in it (Linux), `../lib/` relative to the executable, and the app's `Frameworks/` (macOS). On Linux, the system's search by name comes last |
| An Android or iOS app in release mode | `../lib/` relative to the executable, then the system's search by name, which finds the copy in the app |

Those copies are **not** hashed or otherwise re-verified at load time. `dlopen`
also runs a library's initializers before any check could inspect it, so a check
performed after opening would be too late in any case.

Practical consequences:

- In the first row every place but `../lib/` is relative to the current working
  directory, so anyone who can write to the project can supply the native code it
  runs. That is the same trust boundary as the source tree itself. A **shipped
  program** can be started from any directory, a download folder or a shared one
  included, so it looks at none of them. Nor does it ask macOS or Windows for the
  library by a bare name, because both look for one in the working directory as
  well. Up to package 9.1.0 it did all of this, and could run a library planted
  there: upgrade, or pass `libraryPath` as below.
- The step that asks the system comes from flutter_rust_bridge's loader, which
  first tries the directory named by the environment variable
  `FRB_DART_LOAD_EXTERNAL_LIBRARY_NATIVE_LIB_DIR`, in a shipped program on Linux
  too.
- A stale but loadable build in one of those directories is not detected.
  FRB's content-hash check covers only the *names* of the bridged functions —
  not their argument, return or error types, and not the libsignal version —
  so an older binary built from the same set of function names loads silently
  even when what crosses the bridge has changed. The move of errors from text to
  `LibSignalException` (package 8.0.0, `libsignal_frb` 7.0.0) is such a
  change: under 8.x Dart, `libsignal_frb` 6.4.0 — the library 7.4.1 uses —
  passes `init()`, and every error then fails to decode as a `TypeError` that
  `on LibSignalException` does not catch. Older 6.x libraries were built from
  other function names, so `init()` refuses them.

<<<<<<< before updating
=======
> **Known limitation:** attestation verification of the native libraries is manual (the web module's, above, is not) — the build hook verifies the SHA256 and no attestation. Checking one means X.509 path validation and transparency-log proofs. The Dart team's [`sigstore`](https://pub.dev/packages/sigstore) package has them, but in a native library of its own, which the hook would have to download and load before it could check ours. Automatic (opt-in) verification via an installed `gh` CLI is a possible future hardening step.

### Load-time resolution is not re-verified

The checksum and attestation guarantees above cover the **download**. The file
that is actually `dlopen`ed is a *copy* the Dart SDK or flutter_tools placed
somewhere for the running toolchain, and `Libsignal.init()` searches for it.
Where it looks, in this order, depends on how the program was built:

| Program | Places |
|---|---|
| Run from its project: `dart run`, `dart test`, `flutter test`, a Flutter app in debug or profile mode | `.dart_tool/lib/`, `../lib/` relative to the executable, `build/native_assets/<os>/`, `rust/target/release/`, then the system's search by name |
| Shipped for a desktop: built with `dart build`, or a Flutter app in release mode | its own bundle: the executable's directory (Windows) or `lib/` in it (Linux), `../lib/` relative to the executable, and the app's `Frameworks/` (macOS). On Linux, the system's search by name comes last |
| An Android or iOS app in release mode | `../lib/` relative to the executable, then the system's search by name, which finds the copy in the app |

Those copies are **not** hashed or otherwise re-verified at load time. `dlopen`
also runs a library's initializers before any check could inspect it, so a check
performed after opening would be too late in any case.

Practical consequences:

- In the first row every place but `../lib/` is relative to the current working
  directory, so anyone who can write to the project can supply the native code it
  runs. That is the same trust boundary as the source tree itself. A **shipped
  program** can be started from any directory, a download folder or a shared one
  included, so it looks at none of them. Nor does it ask macOS or Windows for the
  library by a bare name, because both look for one in the working directory as
  well.
- The step that asks the system comes from flutter_rust_bridge's loader, which
  first tries the directory named by the environment variable
  `FRB_DART_LOAD_EXTERNAL_LIBRARY_NATIVE_LIB_DIR`, in a shipped program on Linux
  too.
- A stale but loadable build in one of those directories is not detected.
  FRB's content-hash check covers only the *names* of the bridged functions —
  not their argument, return or error types, and not the libsignal version —
  so an older binary built from the same set of function names loads silently
  even when what crosses the bridge has changed.

>>>>>>> after updating
For a hardened deployment, pin the library explicitly and skip probing
entirely:

```dart
<<<<<<< before updating
await LibSignal.init(libraryPath: '/opt/myapp/lib/liblibsignal_frb.so');
=======
await Libsignal.init(libraryPath: '/opt/myapp/lib/liblibsignal_frb.so');
>>>>>>> after updating
```

A pinned library is no more checked than a probed one, so replace it whenever
you upgrade this package, with a build of the `libsignal_frb` version that
release's build hook downloads: the `version` in the package's
`rust/Cargo.toml`.

### Release & build-trigger protection

The native binaries above are published by `build-libsignal.yml`, triggered by a
`libsignal_frb-*` tag push or by manual dispatch. Two controls guard a publish
by that workflow, mirroring the `pub.dev` environment that gates `publish.yml`'s
publish job:

- **Tag protection** — a repository ruleset reserves creating, moving, and
  deleting **all tags** to repository Admins, so a `write` collaborator cannot
  mint a release tag (`libsignal_frb-*` / `v*`) or any other tag. Admins bypass
  it, its signature rule included; the release scripts sign their tags.
- **Approval gate** — the publishing job runs in the `native-build` environment,
  whose required reviewers must approve before that job releases a binary.
  Unlike the tag ruleset, this also covers the `workflow_dispatch` path.

The approval gate binds only the job that names its environment, and a workflow
file comes from the ref its run starts on: against a collaborator with `write`
access, the limit is who holds that access. Such a collaborator needs no
workflow at all to change what the build hook downloads: `write` can edit a
GitHub Release, so unless that release is immutable (a setting that covers only
releases published after it is turned on), a published version's archives can
be replaced together with the checksums file they are verified against. The
attestation check above, with all three of its options, is the one that does
not come from the release itself.

Rationale, exact `gh` commands to apply/verify/roll back, the current ruleset
inventory, and residual risks are in
[`.github/rulesets/README.md`](.github/rulesets/README.md).

CI workflows run with a least-privilege `GITHUB_TOKEN` (`contents: read` by
default; the jobs that publish a release get the writes that takes, and three
that start or re-run other workflows get `actions: write`),
third-party actions are pinned to commit SHAs, and pub.dev publishing uses
OIDC — no long-lived publishing tokens exist.

<<<<<<< before updating
### Dependency Auditing
=======
CI workflows run with a least-privilege `GITHUB_TOKEN` (`contents: read` by default; the jobs that publish a release get the writes that takes, and three that start or re-run other workflows get `actions: write`), third-party actions are pinned to commit SHAs, and pub.dev publishing uses OIDC — no long-lived publishing tokens exist.
>>>>>>> after updating

Two complementary checks run in CI (on every pull request, and on pushes to
`main` that touch the sources) and can be run locally:

```bash
make rust-audit   # cargo audit — fails on known RustSec vulnerabilities
make rust-deny    # cargo deny — advisories + license + source allow-list policy
```

`rust/deny.toml` restricts dependency sources to crates.io and the official
Signal git repositories, constrains licenses to an AGPL-compatible set, and
refuses a crate version its publisher has yanked.

## Static Analysis

Both language surfaces are linted in CI (and can be run locally):

```bash
make analyze ARGS="--fatal-infos"   # dart analyze — Dart/Flutter lints (fatal infos)
make rust-clippy                    # cargo clippy --all-targets -- -D warnings
make rust-clippy-web                # the same for the code only the web compiles
```

Both Clippy targets treat every warning as an error, so the hand-written Rust
wrapper stays lint-clean. The handful of Clippy lints that are inherent to
the FRB boundary — the many-argument store-callback signatures and the tuple
return types the async wrappers hand back — carry a justified site-local
`#[allow]` rather than a blanket suppression. The FRB-generated bridge is out of
scope. The separate, nightly-only fuzz crate can additionally be linted with
`cd rust/fuzz && cargo +nightly clippy` — a manual command, not part of the CI
clippy gate.

## Fuzzing

<<<<<<< before updating
Most of the byte-parsing entry points (the network/storage boundary) are covered
by `cargo-fuzz` targets under `rust/fuzz/`:
=======
- **Memory Safety**: Core functionality is written in Rust, which provides memory safety guarantees
- **No Unsafe Code**: hand-written Rust is compiled with `unsafe_code = "deny"`; only the FRB-generated bridge is exempt
- **On the web a panic wipes nothing**: WebAssembly traps instead of unwinding, so no destructor runs, and whatever the call held, a secret included, stays in the module's memory until the page is reloaded. On native platforms a panic unwinds, and a value that wipes itself on drop does so
- **Static Analysis**: Dart (`dart analyze --fatal-infos`) and Rust (`cargo clippy`, warnings treated as errors) run in CI, alongside `cargo audit` and `cargo deny`
>>>>>>> after updating

| Target | Covers |
|--------|--------|
| `keys` | `PublicKey` / `PrivateKey` / `IdentityKeyPair` deserialization |
| `messages` | `SignalMessage` / `DecryptionErrorMessage` / `SenderKeyMessage` / `SenderKeyDistributionMessage` / `PlaintextContent` parsing |
| `records` | pre-key / signed-pre-key / session / Kyber record deserialization |
| `certificates` | sealed-sender certificate parsing and validation |
| `crypto_primitives` | HKDF, AES-256-GCM-SIV, fingerprint creation and comparison |
| `session_decrypt` | `PreKeySignalMessage` parsing and decryption (network-controlled ciphertext), through the session it starts, up to the MAC of the message inside |
| `sealed_sender_messages` | `UnidentifiedSenderMessageContent` parsing and `sealedSenderV2ParseSentMessage` |
| `sealed_sender_decrypt` | the sealed-sender envelope (v1 and v2), and the checks on the certificate, the sender and the identity key behind it |
| `group_session` | the sender-key record, through the group operations that load it |

No target decrypts a message on a session that exists already. The parsers of
that message and of the session record are covered on their own.

In CI every target fails on a panic, an arithmetic overflow, a memory error, and
an input that takes more than 30 seconds or 4 GB of memory. The last three,
`crypto_primitives`, and `messages` for the sender-key messages and
`PlaintextContent`, also check what has to be true of an input that gets through:

- a message that parsed gives every field, and serializes to the bytes it was
  read from;
- a message sealed for several recipients gives each of them the key material
  that stands behind their own address, and once put together again it splits the
  same way;
- an envelope under a forged or expired certificate, one sealed by somebody else
  than its certificate names, one from this very device and one from a sender
  with another identity key than the stored one are refused, each with the error
  it has to give, and the store is not asked about a sender before the
  certificate has passed;
- encrypting or decrypting with a sender-key record gives back a changed one,
  not one that would use the same key again, and a distribution message for
  another group is refused;
- what AES-256-GCM-SIV seals it opens again, and the fingerprints two sides make
  of each other show the same number and match when scanned.

> `sealedSenderV2ParseSentMessage` used to build one buffer per recipient out of
> a shared body, so a 570 KB input measured at 1 GB of output. It now returns
> **offsets** instead, which is `O(recipients)` regardless of body size, and
> `SealedSenderV2SentMessage.receivedMessageFor` assembles one recipient's
> message at a time. Bounding the number of recipients you accept is still
> worthwhile; bounding the body size is no longer load-bearing.
>
> The fuzz target holds those offsets against the message alone. Against
> libsignal they are held by `rust/src/ssv2_equivalence_tests.rs` (run by
> `make rust-test`, and by CI): it puts a corpus of crafted messages plus a real
> multi-recipient message through both our parser and libsignal's, asserts the
> reassembled bytes are **identical** to `received_message_parts_for_recipient`,
> and tries truncations (every length of a message up to 4,096 bytes, every 97th
> of a longer one) and a few thousand byte mutations for panics.

```bash
make setup-fuzz                          # one-time: nightly toolchain + cargo-fuzz
make fuzz-seed                           # generate a valid seed corpus
make fuzz ARGS="keys -- -max_total_time=60"
```

Without the seeds a minute of fuzzing does not get past the first public key of a
`PreKeySignalMessage` or a sender certificate.

A dedicated `Fuzz` workflow runs a short smoke pass on every PR that touches
`rust/**` and a longer weekly pass, uploading any crash reproducer as an artifact.

## Store Durability, Write Ordering and Rollback

Storage is **delegated to the application**: this library holds no database, and
every piece of protocol state it advances is handed to your store
implementations. Those writes are part of the protocol's correctness, not cache
updates.

The reason is specific to the Signal Protocol. Message keys are derived
deterministically from stored state — a session record's chain key plus a
counter, or a sender key's chain key plus its iteration — and, unlike MLS, the
Double Ratchet has **no per-message random nonce guard**. Feed libsignal the
same session record twice and it produces the same message key and the same IV.
So a store write that is **lost** (crash, power loss, an unflushed buffer) or a
store that is **rolled back** (restored backup, cloned image, reverted snapshot)
makes the next operation reuse a message key and IV that were already used.

Concretely — libsignal encrypts messages with AES-256-CBC plus HMAC-SHA256
(`signal_crypto::aes_256_cbc_encrypt` over the derived `cipher_key`/`iv`), so a
reused slot means:

- **Encryption becomes deterministic there.** Two different messages sent in the
  same slot leak their relationship: identical plaintexts — or identical leading
  blocks — produce visibly identical ciphertext blocks. (This is CBC, so it is
  not the total plaintext recovery that reusing a stream cipher's keystream would
  give; it is a real confidentiality leak, not a cosmetic one.)
- **Forward secrecy stops working for those messages.** The ratchet's guarantee
  rests on used message keys being deleted; a rewound state can derive them
  again, so a later device compromise recovers messages that should have been
  unrecoverable.
- **Replay protection is rewound with it.** Receive-chain keys are consumed on
  use; restoring them makes the session accept a message it already accepted.

Those are precisely the guarantees the Double Ratchet exists to provide, and
losing them is certain here, not a ~2⁻³² event. Everything below follows from
that.

### The rule: durable before release

> State that a cryptographic operation advanced must be **durably persisted
> before that operation's output is released** — before a ciphertext leaves the
> device, and before a plaintext is displayed, acted on or acknowledged.

**What this library already guarantees.** Every store-write callback is awaited
before the operation returns its result, on all entry points:

| Entry point | Awaited writes, in order, before the result is returned |
|---|---|
| `SessionBuilder.processPreKeyBundle` | `saveIdentity`, `storeSession` |
| `SessionCipher.encrypt` | `saveIdentity`², `storeSession` |
| `SessionCipher.decrypt` (Whisper) | `saveIdentity`¹, `storeSession` |
| `SessionCipher.decrypt` (pre-key) | `markKyberPreKeyUsed`³, `saveIdentity`¹, `removePreKey`, `storeSession` |
| `SealedSenderCipher.encrypt` | `saveIdentity`², `storeSession` |
| `SealedSenderCipher.decrypt` (Whisper) | `saveIdentity`¹, `storeSession` |
| `SealedSenderCipher.decrypt` (pre-key) | `markKyberPreKeyUsed`³, `saveIdentity`¹, `removePreKey`, `storeSession` |
| `GroupCipher.createDistributionMessage` / `processDistributionMessage` / `encrypt` / `decrypt` | `storeSenderKey` |
| `sealedSenderEncryptFromUsmcWithCallbacks` / `sealedSenderDecryptToUsmcWithCallbacks` / `sealedSenderMultiRecipientEncryptWithCallbacks` | *(none — see below)* |

There is no fire-and-forget write anywhere in the bridge, so the *ordering* half
of the rule holds by construction.

> **¹ `saveIdentity` runs only when libsignal saves the identity:** for a
> message that establishes a session or decrypts on the current one. Since
> libsignal v0.106.0 a message that decrypts on an archived session saves
> nothing, so a delayed message cannot roll the stored identity back. The
> bridge forwards what libsignal saved rather than deciding for itself — on
> sealed sender that is the key the inner message's session is bound to, not
> the one the sender certificate names.
>
> **² On encrypt it runs on every message:** libsignal's `message_encrypt`, and
> sealed sender's encrypt through it, saves the key the session is bound to
> right after checking it against the stored one. While that identity is stored
> this changes nothing; for an address whose stored identity you deleted, it
> stores the key again — see
> [Identity trust](#identity-trust-mitm--safety-number-change-detection).
>
> **³ `markKyberPreKeyUsed` answers before anything is written:** `false` — the
> store has recorded this `(kyberPreKeyId, signedPreKeyId, baseKey)` agreement
> before, so the message is a replay — fails the decryption with
> `LibSignalErrorCode.invalidMessage`, and none of the writes after it happen.
> See [Deletes and consumption are writes too](#deletes-and-consumption-are-writes-too).

> **Why `saveIdentity` comes before `storeSession`.** It is libsignal's order
> wherever it does both, and on decrypt it is the safer one to be interrupted
> in: a crash between the two writes leaves the session where it was, so the
> redelivered message still decrypts, rather than a session already past a
> message whose plaintext was never returned. The pre-key rows store the
> session last for a reason of their own, below.

> **The three sealed-sender envelope entry points write nothing.** They do no
> Double Ratchet work: the first seals contents you already encrypted, the second
> stops at the envelope, and the third, the multi-recipient one, reads sessions
> without advancing them. Nothing to persist, nothing to lose.
>
> One obligation moves to you, though.
> `sealedSenderMultiRecipientEncryptWithCallbacks` takes each destination's
> **`SessionRecord` as raw bytes you pass in**, not through `SessionStore` — so
> the "serialize operations per address" rule below applies to code that never
> touches a store. Snapshot the record under the same per-address lock you use
> for `SessionCipher`, or you may hand it a record another operation is midway
> through replacing. What the library cannot do for you is decide
when your write became durable, or stop you from running two operations on one
session at the same time.

> **Why `storeSession` is last on the pre-key rows.** The two consumption
> writes fire only when the pre-key message actually establishes a new session —
> that is libsignal's own rule, and the bridge reports what libsignal did rather
> than what the message referenced. A redelivered pre-key message that matches
> the session it already created consumes nothing the second time. That makes
> the order load-bearing: if the session were persisted first and the process
> died before `removePreKey`, the redelivered message would match the persisted
> session, consume nothing, and leave a one-time pre-key usable forever.
>
> `markKyberPreKeyUsed` comes first, as in libsignal: its answer is the check
> that refuses a replayed agreement, so nothing may be written before it.
> After it the order is the bridge's own — since v0.106.0 libsignal stores the
> session before it removes the one-time pre-key — and the bridge keeps the
> session last for the reason above.
>
> Writing the session last does **not** make every crash recoverable — it picks
> the safer failure. Crash after a durable `markKyberPreKeyUsed` but before
> `storeSession` and there is no session, while the one-time Kyber key is
> already retired; the redelivered message then fails to decrypt at all
> (`loadKyberPreKey` correctly refuses to serve it) and is lost. That is the
> trade this order makes: **one message lost rather than a one-time pre-key
> reusable forever**, consistent with "never roll state backwards" below.
> Implementation 2 — a transaction around the whole call — removes the window
> instead of choosing a side, which is one more reason to prefer it.

**Two conforming implementations.** Pick one:

1. **Durable inside the callback** — the write is on stable storage before the
   future completes.

   ```dart
   @override
   Future<void> storeSession(ProtocolAddress address, SessionRecord record) async {
     await _lock.synchronized(() async {
       await _appendRecord(address, record);
       await _file.flush(); // fsync — see platform limits below
     });
   }
   ```

   Simple, and correct even if the caller forgets everything else. Costs one
   `fsync` per message.

2. **A transaction around the call, committed before release** — cheaper, and it
   also makes the multiple writes of one operation atomic (the table above shows
   that a single `decrypt` can issue four separate callbacks; a crash between
   them otherwise leaves session and identity inconsistent).

   ```dart
   final ciphertext = await db.transaction((txn) {
     // The stores must write through *this* transaction — see the note below.
     return cipherWithStoresOn(txn).encrypt(bob, body);
   });
   // commit has returned durably here — only now may the ciphertext be sent
   await transport.send(ciphertext);
   ```

   The invariant is **commit, then release**. If the commit fails, do not
   release the output: rolling back is safe precisely because nothing was
   released. The converse is not — once a ciphertext has been sent, that
   transaction must never be rolled back.

   > **Route the store's writes through the ambient transaction.** A store that
   > holds its own database handle writes *outside* the transaction, which
   > silently defeats both the atomicity and the commit barrier — and with
   > `sqflite` it does worse: using the `db` object inside `db.transaction(...)`
   > [deadlocks](https://github.com/tekartik/sqflite/blob/master/sqflite/doc/troubleshooting.md),
   > so the whole operation hangs. Pass the transaction object into the stores
   > for the duration of the call (`drift` does this for you: its transactions
   > are zone-scoped, so inner queries are routed automatically).

**Non-conforming**, however convenient: returning from a store callback once the
record is in a `Map`, an unflushed file, a write-behind cache or a background
queue; `unawaited(...)` inside a store method; SQLite with
`synchronous = OFF`/`NORMAL` while relying on option 1.

### Deletes and consumption are writes too

- A non-durable `deleteSession` / `deleteAllSessions` resurrects the deleted
  session after a crash. Resuming a session whose keys were already used is the
  same failure as a rollback.
- `removePreKey` and `markKyberPreKeyUsed` consume a one-time key. If that write
  is lost, the key is offered again as unused: forward secrecy for the initial
  message is weakened (it still exists on the device for a later attacker), and a
  replayed pre-key message can re-establish a session whose message keys have
  already been used. Note that `markKyberPreKeyUsed` only protects anything if
  your `loadKyberPreKey` then **refuses to serve a marked one-time key** —
  last-resort Kyber keys are meant to be reused and the record does not say which
  kind it is, so the store must remember that from the moment it generated the
  key. A durable mark that nothing consults buys nothing. For a last-resort key,
  which by design stays in service, the defence is instead the
  `(kyberPreKeyId, signedPreKeyId, baseKey)` triple the callback carries: record
  it durably and return `true`, and return `false` when it repeats. That answer
  refuses the replayed pre-key message before anything is written (limitation 5
  below says what it depends on).
- On failure, **never roll state backwards**. If an operation throws after some
  writes already landed, the safe recovery is to keep the persisted state and
  drop the message — losing a message is recoverable, rewinding a ratchet is
  not. Make store writes idempotent so retries are harmless.

### Serialize operations per address

The `load → ratchet → store` cycle is a critical section, and **a lock inside
the store does not protect it**. Two concurrent `SessionCipher.encrypt` calls for
the same address both load the same session record, both derive the same message
key, and the second `storeSession` overwrites the first — deterministic key
reuse, with no crash involved. This is the failure mode most likely to be hit in
practice: one stray `unawaited(cipher.encrypt(...))`, or two sends triggered from
a UI, is enough.

Hold the lock around the **whole** cipher call:

```dart
import 'package:synchronized/synchronized.dart';

// One map per store instance. What needs serializing is access to the store, so
// do not scope this to a single (possibly short-lived) SessionCipher object.
final _sessionLocks = <String, Lock>{};

Future<CiphertextMessage> sendTo(ProtocolAddress to, Uint8List body) {
  final key = '${to.name()}:${to.deviceId()}';
  return _sessionLocks
      .putIfAbsent(key, Lock.new)
      .synchronized(() => cipher.encrypt(to, body));
}
```

Scope notes:

- One address is one critical section. `SessionCipher`, `SealedSenderCipher` and
  `SessionBuilder` all advance the *same* session, so they must share the lock
  for that address.
- Group messaging serializes per `(sender address, distribution ID)` — the
  identity of a sender key.
- If your store is shared across isolates or processes, the lock must be too
  (a database transaction with row locking, or a single owning isolate).

### Rollback protection is a deployment property

At-rest encryption — Keychain, Keystore, SQLCipher, a sealed key — provides
**confidentiality, not rollback protection**. An attacker (or a well-meaning
restore) that replaces the whole encrypted store with an earlier copy of itself
does not need to decrypt anything to rewind your ratchets.

Realistic rollback vectors, in rough order of likelihood: restoring a device or
app backup, migrating to a new device, reverting a VM/container image or a
filesystem snapshot, and — for anything server-side or desktop — restoring from
an ordinary backup.

Neither iOS nor ordinary Android app storage exposes a monotonic counter or
rollback-resistant data facility an app can use to *detect* this, so treat
anti-rollback as a deployment obligation, and implement the achievable form:

- **Bind the store to a non-backed-up marker.** Store a random installation ID
  in storage that does not travel with backups — an iOS Keychain item with a
  `…ThisDeviceOnly` accessibility class, Android's `no_backup` directory or
  `android:allowBackup="false"` — and record it inside the store as well. If the
  two disagree (or the marker is gone), the store you are holding is a restored
  copy: treat it as a **session reset**. Discard/archive the sessions and sender
  keys and let fresh ones be established, instead of resuming ratchet state whose
  keys may already have been used.
- **Treat an unclean shutdown the same way** when you cannot prove your writes
  were durable (see the web note below): clear a "clean shutdown" flag on start,
  set it on graceful exit, and on a start that finds it missing, reset sessions
  rather than resuming them. A session reset is visible to the user and costs a
  re-handshake; a reused message key is not visible at all.
- Identity keys are the exception: they are *meant* to survive, and rotating them
  triggers safety-number changes for every contact. Persist those durably, and
  scope the reset above to session / sender-key state.

Residual risk to state plainly in your own threat model: an attacker with
repeated write access to the device's storage can roll back a store between
sends, and no application-level measure fully prevents that.

### Platform limits worth knowing

- **Apple platforms.** `dart:io`'s `RandomAccessFile.flush()` / `File.flush()`
  calls `fsync(2)`, which on macOS and iOS hands the data to the drive but does
  **not** force its write cache to stable media; Apple's full barrier
  (`F_FULLFSYNC`) is not exposed through `dart:io`. Process and OS crashes are
  covered; sudden power loss is not. SQLite can request the barrier —
  `PRAGMA fullfsync = ON` (with `synchronous = FULL`) — which is the main reason
  to prefer SQLite over hand-rolled files on Apple platforms.
- **Newly created files.** `fsync` on a file does not make its *directory entry*
  durable, and `dart:io` cannot `fsync` a directory. A file created and then
  flushed can still vanish on power loss. Prefer appending to / overwriting a
  file created once (as the reference store does), or let a database handle it.
- **Web.** IndexedDB provides no power-loss durability guarantee: browsers
  default to relaxed durability, flushing lazily, and a strict mode is only
  available in newer APIs and not on every engine. The strongest available
  signal is to resolve the store callback on the transaction's `complete` event
  (not on request success), and to ask for strict durability where the engine
  supports it. Because that still is not a barrier, web deployments should use
  the clean-shutdown/session-reset mitigation above, and their threat model
  should state that ratchet durability is best-effort on this platform. This is
  a property of the platform, not of the callback design — a Rust-owned store
  compiled to WASM would face exactly the same IndexedDB semantics.
- **A working reference** lives in the repository (it is not part of the
  published archive):
  [`example_cli/lib/stores/durable_file_stores.dart`](https://github.com/djx-y-z/libsignal_dart/blob/main/example_cli/lib/stores/durable_file_stores.dart)
  is an append-only journal that flushes before returning from every write,
  serializes writes internally, replays on open and tolerates a torn tail, with
  all six stores on top of it.
  [`example_cli/lib/demos/durable_store_demo.dart`](https://github.com/djx-y-z/libsignal_dart/blob/main/example_cli/lib/demos/durable_store_demo.dart)
  proves the round trip by reopening the stores from disk and continuing an
  established conversation.

## Store Confidentiality at Rest (the sealed-store pattern)

The section above is about *losing* store writes. This one is about *reading*
them. Every record your stores persist — `PreKeyRecord`, `SignedPreKeyRecord`,
`KyberPreKeyRecord`, `SessionRecord`, the sender-key record — and your
`IdentityKeyPair` serialize **with their secret key material included**. Write
those bytes to a file, a plain SQLite
database or IndexedDB and the private keys are on disk in the clear.

The library does not encrypt them for you, and deliberately holds no key to do it
with. It is a pure Dart package with no platform-channel access, so it cannot
reach Keychain, Android Keystore, DPAPI or libsecret on any platform — and on the
web there is no key source at all that does not require the user to type a
passphrase every session. Confidentiality at rest is yours, the same way
[durability](#store-durability-write-ordering-and-rollback) is.

What the library does give you is the primitive: `Aes256GcmSiv` and `hkdfDerive`
are part of the public API and execute entirely in Rust.

### The pattern

Install the key-encryption key **once**, then keep only the opaque cipher handle:

```dart
// Once per app launch. loadKekFromPlatform() is yours — see the table below.
final kek = SecureBytes.wrap(await loadKekFromPlatform());
final cipher = Aes256GcmSiv(key: kek.bytes); // Rust zeroizes the key immediately
kek.dispose();                               // and so do you, on the Dart side

// _randomBytes and _bind are your helpers; _bind is described under rule 2.
Uint8List seal(int kind, int id, Uint8List plaintext) {
  final nonce = _randomBytes(12);
  return Uint8List.fromList([
    _formatVersion,
    ...nonce,
    ...cipher.encrypt(
      plaintext: plaintext,
      nonce: nonce,
      associatedData: _bind(_formatVersion, kind, id),
    ),
  ]);
}

Uint8List unseal(int kind, int id, Uint8List blob) {
  if (blob[0] != _formatVersion) throw StateError('unknown blob version');
  return cipher.decrypt(
    ciphertext: blob.sublist(13),
    nonce: blob.sublist(1, 13),
    // Bound to the slot being read — never to anything inside the blob.
    associatedData: _bind(_formatVersion, kind, id),
  );
}
```

Four rules. Breaking any of them turns this from hardening into a security
regression:

1. **Install the KEK once, as a handle.** `Aes256GcmSiv(key:)` zeroizes the key
   after constructing the cipher, so the master secret crosses into Dart exactly
   once per launch. Never take a raw KEK per operation — that would put the
   master secret in the Dart heap on *every* store write, which is strictly worse
   than storing records in the clear with the KEK never present at all.
2. **Bind every blob to its slot via AAD, and rebuild that AAD from the slot you
   are reading.** Set `associatedData` to (format version, record kind, record
   id). Without it, an attacker who can write to your store can substitute blobs:
   pre-key 5's blob into pre-key 7's slot, or a session blob into a
   signed-pre-key slot — the AEAD will happily authenticate a blob that decrypts
   correctly but belongs somewhere else. Deriving the AAD from fields carried
   *inside* the blob defeats the whole mechanism, because the attacker controls
   those too.
3. **Get the nonce right.** 12 bytes, freshly random per write, or derived from
   (kind, id, counter). This is why AES-GCM-**SIV** is the right primitive here
   and plain AES-GCM is not. The Double Ratchet rewrites a session record on
   every single message, so a repeated nonce is a realistic outcome of an
   ordinary bug — and under nonce reuse plain GCM leaks its GHASH authentication
   key, which lets an attacker forge blobs your store will accept. AES-GCM-SIV is
   nonce-misuse resistant: confidentiality and authenticity survive, and the only
   thing that leaks is that two writes had identical plaintext under the same
   nonce and AAD.
4. **Prefix a format version byte.** You will want to change the AAD layout or
   rotate the KEK eventually; a blob you cannot identify is a blob you cannot
   migrate.

Sealing does not change the durability contract. A sealed write must still be
durable before the future completes, and the ordering rules above still apply.

### What this defends against, and what it does not

**Does defend:** an attacker who reads your storage without executing code in
your process — a stolen disk or device image, a file backup, another application
reading your files, a store implementation that has no encryption of its own.
That is the realistic threat for a messaging client's key material, and it is
worth closing.

**Does not defend:** an attacker executing code inside your process. Dart and
Rust share one address space on native platforms, on the web an attacker on your
origin reaches the WebAssembly module's memory, and any code running as Dart has
`dart:ffi` and `Pointer.fromAddress` — so it can read process memory directly, or
simply call the same `decrypt` you do. This is the "compromised host" case
already listed in [Threat Model Limitations](#threat-model-limitations), and no
arrangement of keys inside this library changes it.

### Where the KEK comes from

The KEK is the application's responsibility, and the honest answer differs sharply
by platform:

| Platform | Source | Notes |
|---|---|---|
| **Android** | Keystore (TEE/StrongBox) seals a 32-byte KEK your app unseals at launch | Keystore can also hold an AES key that never leaves the TEE, but using it means doing the record encryption in Java through `AndroidKeyStore` — outside this library, and not the pattern above |
| **iOS / macOS** | Keychain, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` | The KEK bytes are returned into process memory. The Secure Enclave stores only P-256 keys, so it cannot hold this KEK directly |
| **Windows** | DPAPI, user scope | Protects against another user and against an offline disk; not against malware running as the same user |
| **Linux (desktop)** | Secret Service / libsecret | Typically unlocked together with the login session and usually without hardware backing |
| **Linux (headless)** | *nothing* | File permissions are the only boundary. Say so in your own threat model |
| **Web** | *nothing without user input* | See below |

On the web there is no satisfying answer. A non-extractable `CryptoKey` in
IndexedDB keeps the key material out of the JS and WASM heaps, but it gives any
code running on your origin an unlimited decryption oracle, and it cannot be used
with `Aes256GcmSiv` at all — SubtleCrypto is asynchronous and holds the key
itself, so you would be writing a second, differently-formatted sealing path. A
passphrase stretched with Argon2id is the only option that genuinely protects
data at rest, and it costs a prompt every session, which is incompatible with
receiving messages in the background. Storing a raw key in IndexedDB or
`localStorage` protects against nothing at all. Choose deliberately and document
the choice.

## Identity Trust (MITM / safety-number-change detection)

Identity-trust is **enforced on every session operation**, matching upstream
libsignal's `is_trusted_identity` semantics: session establishment
(`processPreKeyBundle`), encryption (`SessionCipher.encrypt` and
`SealedSenderCipher.encrypt` — upstream's `Direction::Sending` check), and
decryption of both pre-key and regular (Whisper) messages, including Sealed
Sender (`Direction::Receiving`). The library pre-seeds the previously-trusted
remote identity (read from your `IdentityKeyStore.getIdentity`) into libsignal,
so a **remote identity key that differs from the stored one is rejected with
`LibSignalErrorCode.untrustedIdentity`** rather than being silently accepted — whether it
arrives in a new bundle / pre-key message or disagrees with the identity bound
to an existing session. First contact (no stored identity) is
trusted-on-first-use — with one deliberate exception, below.

**The two sealed-sender envelope encryptions do not trust on first use.**
`sealedSenderMultiRecipientEncryptWithCallbacks` and
`sealedSenderEncryptFromUsmcWithCallbacks` need the recipient's identity key
directly rather than through a session, so a destination your
`IdentityKeyStore.getIdentity` returns `null` for is **refused**, not accepted.
You cannot address an account you have never seen.

For multi-recipient sends, be precise about *which* destination is looked up:
libsignal resolves one identity per **contiguous run of destinations sharing an
address name**, using the run's **first** destination. That is correct — Sealed
Sender v2 derives its per-recipient key material per account, and all of an
account's devices share one identity key — but it means the refusal is not
per-device, and whether an unknown device is refused depends on where it sits in
your list:

| destinations | result |
|---|---|
| `[bob.1 known, bob.2 unknown]` | **accepted** — one run, resolved from `bob.1` |
| `[bob.2 unknown, bob.1 known]` | refused — one run, resolved from `bob.2` |
| `[bob.1 known, carol.1, bob.2 unknown]` | refused — `carol.1` splits the run, so `bob.2` is looked up |

In every accepted case the key material is derived from an identity you *do*
trust, so an unknown device cannot read a message it was not entitled to. Sort
each account's devices together and the behaviour is uniform.

### Message inspection is not authentication

`SignalMessage`, `PreKeySignalMessage`, `SenderKeyMessage`,
`SenderKeyDistributionMessage`, `PlaintextContent` and
`UnidentifiedSenderMessageContent` can all be `deserialize`d without any key.
That validates **structure only**. MACs and signatures are checked when the
message is decrypted or processed, so every field you read off an un-decrypted
message — sender identity key, pre-key ids, group id, distribution id — is
attacker-controlled until then. Do not route, attribute, or make trust decisions
on those values alone.

Two consequences worth stating outright:

- `SenderKeyDistributionMessage` has **no `chainKey()` accessor** by design: the
  chain key is secret key material and the type has no from-parts constructor,
  so an accessor would only add a way to leak it. This does not make the bytes
  safe — the chain key is a field of the serialized message, so a serialized
  distribution message is itself a secret and must be handled as one.
- `sealedSenderDecryptToUsmcWithCallbacks` is the exception that *does*
  authenticate. It runs the same three gates `SealedSenderCipher.decrypt` puts
  in front of its plaintext, in the same order:
  1. it takes `trustRoot` and `timestamp` and validates the sender certificate.
     This is not optional. libsignal's own `sealed_sender_decrypt_to_usmc` binds
     the certificate only to whoever sealed the blob, and sealing needs nothing
     but the recipient's *public* identity key — so without the trust-root check
     anyone could mint a certificate naming any sender and any group, and a
     caller reading `senderCertificate()` or `groupId()` off the result would
     aim its resend request wherever the attacker chose.
  2. it takes `localName` and `localDeviceId` and refuses a certificate naming
     this very device as a **self-send**, the way upstream's
     `sealed_sender_decrypt` does. Without it a server that reflects your own
     message back has you unseal it and report yourself as the sender, and a
     caller acting on that would aim a resend request at itself. Upstream also
     matches on the sender's E.164; this package has no local E.164 to compare,
     so the service id is the whole test on both paths.
  3. it takes `getIdentity` and rejects a certificate whose identity key differs
     from the one you have stored for that sender, with the same
     `untrustedIdentity` code the decrypt path raises. A valid certificate is
     not the same claim as a familiar peer: a sender who re-registers gets a
     perfectly valid certificate carrying a **new** identity key, which is a
     safety-number change. Gate 1 alone would hand that back silently while
     `SealedSenderCipher.decrypt` refuses it. As on that path, no stored
     identity means first contact and is accepted.

  One difference from the decrypt path is worth knowing, because it is not a
  weakening: gate 3 compares the key carried by the **certificate**, while the
  decrypt path lets libsignal compare the key bound into the *session* (or
  carried by the inner `PreKeySignalMessage`). Upstream never checks that those
  two agree. Comparing the certificate's key is the right test for a function
  that hands the certificate back, and it is the stricter of the two — a
  certificate carrying a key you have not stored is refused here even when the
  session it wraps would still decrypt.

  Handle the error the same way as on the decrypt path — see
  [Identity trust](#identity-trust-mitm--safety-number-change-detection) above.

Applications **must handle `LibSignalErrorCode.untrustedIdentity`** (branch on
the exception's `code`, not on its text). On a pre-key message the new key comes
from the message itself and is compared before the message is authenticated, so
the code shows that someone presented another key for that address, not that
the contact changed keys. Treat it as a possible safety-number change: surface
it to the user, and only after they have verified the new identity save it in
your store and, in the same step, archive or delete the sessions still bound to
the old key: messages on them are rejected once the new key is trusted, so a
fresh session has to be established. Removing the stored identity instead is not
a way to accept the new one — while the old session is current, the next message
sent on it stores the old key again, because libsignal saves the key a session
is bound to on every message it encrypts. Make the change under the locks of
all that contact's devices: an encryption already in flight read the old
identity and writes it back when it finishes (see
[H: Concurrency Safety](#h-concurrency-safety)). An archived session is never
made current again, so until the
peer's new pre-key message arrives or you build one with
`SessionBuilder.processPreKeyBundle`, encrypting to that address throws
`LibSignalErrorCode.sessionNotFound`. Continue to offer fingerprint /
safety-number verification via `Fingerprint`.

This depends on your `IdentityKeyStore` implementing `getIdentity` correctly (the
provided in-memory store does). A store that always returns `null` from
`getIdentity` effectively disables the check.

## Known Limitations

1. **Dart VM memory:** Dart's garbage collector may copy data before Rust can zero it. This is a platform limitation, and the Rust side is covered only in part: this package zeroizes the serialized key material it receives, but libsignal's key objects are not wiped on drop (see [Cleanup timing and secret material](#cleanup-timing-and-secret-material)).

2. **Timing side channels:** All cryptographic operations run in Rust on constant-time implementations — libsignal-protocol, and the RustCrypto crates behind `hkdfDerive` and `Aes256GcmSiv` (see [B: Timing Attack Prevention](#b-timing-attack-prevention)). Avoid comparing cryptographic data directly in Dart.

3. **Store persistence:** In-memory stores lose all state on app restart. Production apps must implement persistent stores.

4. **Durability and rollback are delegated:** the library cannot verify that your store writes reached stable storage, cannot serialize your calls for you, and cannot detect that the store it was handed is a restored copy. `fsync` is not a full barrier on Apple platforms and IndexedDB gives no power-loss guarantee on the web. See [Store Durability, Write Ordering and Rollback](#store-durability-write-ordering-and-rollback) for the contract and the achievable mitigations.

5. **Last-resort Kyber replay protection is your store's answer:** `markKyberPreKeyUsed` receives the full `(kyberPreKeyId, signedPreKeyId, baseKey)` triple libsignal's own store trait receives, and its answer is libsignal's replay check: `false` fails the decryption with `invalidMessage` before anything is written. A store that does not record the triples and always answers `true` leaves a *last-resort* key open to replay: a pre-key message that used no one-time EC pre-key builds its session again once that session has left the record — since libsignal v0.106.0 that takes three newer archived sessions, not forty — and whether a bundle carries a one-time pre-key is the server's choice. The record is only as good as its durability: a store restored from a backup has forgotten the agreements made since (see [Store Durability, Write Ordering and Rollback](#store-durability-write-ordering-and-rollback)). Refuse by answering, never by throwing — a store callback that throws panics the Rust worker instead of surfacing a clean error, and on the web the call never completes. One-time keys are unaffected: retiring them in `loadKyberPreKey` blocks the replay before decryption, on both entry points.

### Plaintext Handling After Decryption

After decryption, plaintext is intentionally NOT zeroized because:

1. **Plaintext is application data** - per NIST guidelines, zeroization applies to cryptographic keys and secret data, not application plaintext
2. **Responsibility transfer** - once decrypted, data belongs to the application layer
3. **Keys are treated differently, though only partly zeroized** - the serialized key material this package receives in Rust (the input to `deserialize`, the identity key pair bytes a store callback returns) is zeroized after use, but libsignal's key and session objects are not wiped when dropped (see [Cleanup timing and secret material](#cleanup-timing-and-secret-material))

If your application requires plaintext zeroization, implement it at the Dart layer after processing.
