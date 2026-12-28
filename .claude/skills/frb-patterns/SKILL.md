---
name: frb-patterns
description: Flutter Rust Bridge patterns and best practices for libsignal. Use when writing Rust API code, adding new bindings, implementing DartFn callbacks, or troubleshooting FRB issues.
---

# FRB Patterns for libsignal

Patterns and templates for writing correct Flutter Rust Bridge code in this project.

## Architecture Overview

```
┌─────────────────────────────────────────────┐
│     libsignal-protocol (Rust crate)         │  ← Pure Rust, statically linked
├─────────────────────────────────────────────┤
│       rust/src/api/*.rs (Rust wrappers)     │  ← FRB-annotated functions
├─────────────────────────────────────────────┤
│      lib/src/rust/*.dart (FRB generated)    │  ← Auto-generated Dart API
├─────────────────────────────────────────────┤
│           lib/src/stores/*.dart             │  ← Dart store interfaces
└─────────────────────────────────────────────┘
```

## Constructor-Style API Pattern

Use `impl` blocks for constructors so FRB generates idiomatic Dart:

```rust
// ✅ CORRECT - generates PrivateKey.generate() in Dart
impl PrivateKey {
    #[flutter_rust_bridge::frb(sync)]
    pub fn generate() -> Result<PrivateKey, LibSignalException> {
        let key_pair = KeyPair::generate(&mut OsRng.unwrap_err());
        Ok(PrivateKey { inner: key_pair.private_key })
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn deserialize(mut bytes: Vec<u8>) -> Result<PrivateKey, LibSignalException> {
        let result = NativePrivateKey::deserialize(&bytes).map_err(LibSignalException::from);
        bytes.zeroize(); // the input is a secret: wipe it on both paths
        Ok(PrivateKey { inner: result? })
    }
}

// ❌ WRONG - generates privateKeyGenerate() as a top-level function in Dart
pub fn private_key_generate() -> Result<PrivateKey, LibSignalException> { ... }
```

**Dart usage:**
```dart
final key = PrivateKey.generate();      // Constructor-style
final bytes = key.serialize();           // Method
final restored = PrivateKey.deserialize(bytes: bytes);
```

## Opaque Type Pattern

Wrap libsignal types in opaque structs:

```rust
use libsignal_protocol::PrivateKey as NativePrivateKey;

pub struct PrivateKey {
    inner: NativePrivateKey,
}

impl PrivateKey {
    // For the other modules of `rust/src/api/`
    pub(crate) fn native(&self) -> &NativePrivateKey {
        &self.inner
    }
}
```

<<<<<<< before updating
No attribute is needed: codegen makes such a struct opaque by itself
(`RustAutoOpaqueInner` in the generated Dart). FRB drops the value when Dart
collects the handle; see Memory Management below for secrets.
=======
FRB drops the value when Dart collects the handle; see Memory Management below for
secrets.
>>>>>>> after updating

## Transparent Struct Pattern

For data types that cross FFI as plain values:

```rust
pub struct MyResult {
    pub data: Vec<u8>,
    pub count: u32,
}

pub enum MyEnum {
    OptionA,
    OptionB,
    OptionC,
}
```

FRB generates Dart classes/enums with constructors automatically.

## DartFn Callbacks for Store Operations

For operations requiring Dart store callbacks:

```rust
pub async fn process_prekey_bundle_with_callbacks(
    remote_name: String,
    remote_device_id: u32,
    local_name: String,
    local_device_id: u32,
    bundle: &PreKeyBundle,
    // Store callbacks
    load_session: impl Fn(String, u32) -> DartFnFuture<Option<Vec<u8>>> + Send + Sync + 'static,
    store_session: impl Fn(String, u32, Vec<u8>) -> DartFnFuture<()> + Send + Sync + 'static,
    get_identity_key_pair: impl Fn() -> DartFnFuture<Vec<u8>> + Send + Sync + 'static,
    get_local_registration_id: impl Fn() -> DartFnFuture<u32> + Send + Sync + 'static,
    save_identity: impl Fn(String, u32, Vec<u8>) -> DartFnFuture<()> + Send + Sync + 'static,
    get_identity: impl Fn(String, u32) -> DartFnFuture<Option<Vec<u8>>> + Send + Sync + 'static,
) -> Result<(), LibSignalException> {
    // Load, run, write back: see below
}
```

There is no `is_trusted_identity` callback. Trust is enforced with what
`get_identity` returns: the key goes into libsignal's own store before the call
(`preseed_identity` in `rust/src/api/mod.rs`), and libsignal refuses a different
one.

### Write Ordering and Durability (requirement, not style)

The `.await` on every write callback is load-bearing. When a wrapper delegates
state persistence to Dart callbacks, two rules apply:

1. **Await every write callback before returning the operation's result.** A
   fire-and-forget write (or one awaited after `Ok(...)` is built) lets the
   caller act on output whose state may never be stored.
2. **The Dart callback must not resolve its future until the write is durable.**
   Resolving once the value is in a map, an unflushed file or a write-behind
   queue satisfies rule 1 while still losing the write to a crash.

Together these give "persist, then release". Rule 1 is the wrapper's job and
holds by construction once every callback is awaited; rule 2 is the
application's, so the wrapper has to *state* it — the caller cannot infer it
from the signature. What a lost or rolled-back write actually costs is
protocol-specific, so document that price in the package's own `SECURITY.md`
rather than here.

### Callbacks Are Not Failable

A `DartFnFuture<T>` has no error channel. If the Dart closure throws, FRB does
**not** turn it into a `Result` the Rust side can handle — it panics the worker
thread:

```
thread 'tokio-rt-worker' panicked at src/frb_generated.rs:
Dart throws exception but Rust side assume it is not failable: <the error>
```

This does not mirror Error Handling below, and the asymmetry is easy to assume
away: a `Result<T, LibSignalException>` returned *from* Rust becomes a
`LibSignalException` in Dart, but an exception thrown *into* Rust from a
callback is a panic. Nothing in the
signature says so, and nothing fails at compile time.

Two consequences:

1. **Document that callbacks must not throw**, and say it on the Dart-facing
   interface — the implementer is the one who has to honour it.
2. **A callback cannot act as a veto.** To let the Dart side reject something,
   give the callback a return type that expresses rejection, so Rust decides:

   ```rust
   // Cannot work: the Dart side has no way to signal "no" but to throw.
   check: impl Fn(Vec<u8>) -> DartFnFuture<()> + Send + Sync + 'static,

   // Works: the Dart side reports, the Rust side branches on it.
   check: impl Fn(Vec<u8>) -> DartFnFuture<bool> + Send + Sync + 'static,
   ```

Note that a write-back callback invoked *after* the operation's real work is
done cannot abort that work whatever it returns — the result already exists. If
a check has to be able to stop an operation, it must run before it, which
usually means a read callback rather than a write one. It can still stop the
operation's *effects* if it runs before every other write-back and before the
result is returned: `markKyberPreKeyUsed` answers `bool` and comes first, so a
`false` leaves nothing written and no plaintext released — the point at which
libsignal makes the same check inside its own call.

### Load, Run, Write Back

<<<<<<< before updating
libsignal's operations take stores that implement its own traits. Every entry
point here runs one in three steps (`message_encrypt_with_callbacks` in
`rust/src/api/session_cipher.rs` is the one to copy):
=======
This works in a bridged function that is neither `#[frb(sync)]` nor `async`: FRB
runs it on a thread of its own, and Dart's isolate stays free to answer. A sync
function runs on the isolate's own thread, which would wait for itself. In an
`async fn`, await the callback instead. On the web there is no second thread, and
`block_on` over a callback never returns.
>>>>>>> after updating

1. **Await the read callbacks**, and hold what is secret in `Zeroizing`. A Dart
   callback that throws panics the worker thread, and only a `Drop` runs then.
2. **Run libsignal in a plain function**, on libsignal's in-memory stores filled
   with what was read, driving its future with `futures::executor::block_on`.
   Those stores never wait for anything, so it returns at once.
3. **Await the write callbacks**, in libsignal's own order, and return the result
   after the last one.

What to write is what libsignal wrote, not what the message says: the stores in
`rust/src/recording_stores.rs` record its calls. A redelivered pre-key message,
for one, consumes no keys.

Do not hand libsignal a store that calls Dart:

- Its traits are `#[async_trait(?Send)]`, so a future that awaits through such a
  store is not `Send`, and FRB takes only `Send` futures on native targets.
- `block_on` inside such a store runs inside the `block_on` of step 2, and nested
  calls panic with `EnterError`.

The attribute on the `impl` has to be the upstream trait's own. When that is
`?Send`, as here, a future that awaits through the adapter is not `Send`, and FRB
takes only `Send` futures on native targets, so a bridged `async fn` cannot await
it. Then go in three steps: await the read callbacks, run the operation in a plain
function over in-memory stores filled with what was read, and await the write
callbacks before returning the result.

## Sync vs Async Functions

### Sync Functions (Simple Operations)

```rust
impl PrivateKey {
    #[flutter_rust_bridge::frb(sync)]  // Mark as sync
    pub fn serialize(&self) -> Result<Vec<u8>, LibSignalException> {
        Ok(self.inner.serialize())
    }
}
```

### Async Functions (Store Operations)

```rust
// No #[frb(sync)] - FRB generates Future<T> in Dart
pub async fn message_encrypt_with_callbacks(
    plaintext: Vec<u8>,
    load_session: impl Fn(String, u32) -> DartFnFuture<Option<Vec<u8>>> + Send + Sync + 'static,
    // ...
) -> Result<EncryptResult, LibSignalException> {
    // async implementation
}
```

## Error Handling

Every fallible bridged function returns `Result<T, LibSignalException>`
(`rust/src/api/error.rs`), and Dart then throws a `LibSignalException` whose
`code` a caller can branch on — never a `String` it would have to match:

```rust
pub fn deserialize(bytes: Vec<u8>) -> Result<PublicKey, LibSignalException> {
    let key = NativePublicKey::deserialize(&bytes).map_err(LibSignalException::from)?;
    Ok(PublicKey { inner: key })
}
```

- **A libsignal error keeps libsignal's code.** Convert it with
  `LibSignalException::from` (there are `From` impls for `SignalProtocolError`,
  `CurveError`, `InvalidDeviceId` and `FingerprintError`), and give it a prefix
  with `.context("…")`, which keeps the code.
- **An error this crate raises names its code**:
  `LibSignalException::new(code, …)`, or the `invalid_argument` / `internal`
  shorthands.
- **There is no `From<String>`, on purpose.** With one,
  `.map_err(|e| format!("…: {e}"))?` would compile and quietly replace
  libsignal's code with a generic one.
- **Another error type still compiles** — `-> Result<T, String>` included — and
  Dart then gets that type. `generated_bindings_use_no_other_error_type` fails
  when any bridged function declares one, so run `make codegen` and
  `make rust-test` after adding a function.
- **Codes change only in a major release.** The module doc of `error.rs` says
  how a code is chosen.

This works in one direction only. A Dart exception thrown *into* Rust from a
DartFn callback is not converted — it panics the worker thread. See "Callbacks
Are Not Failable" above before designing a callback that needs to reject.

## Memory Management

**FRB handles cleanup automatically via Rust's ownership system.**

- Opaque types are dropped when Dart's GC collects them
- No finalizers to register, no double-free concerns
- `dispose()` is never needed for correctness

<<<<<<< before updating
When the GC runs is not predictable, so dispose of what holds a secret
(`PrivateKey`, `KyberSecretKey`, key pairs, records) as soon as it is not needed:

```dart
final key = PrivateKey.generate();
try {
  final signature = key.sign(message: data);
=======
When the GC runs is not predictable, so dispose of what holds a secret as soon as
it is not needed:

```dart
final key = MyType.create(param: 'value');
try {
  final bytes = key.serialize();
>>>>>>> after updating
  // ...
} finally {
  key.dispose(); // dropped now, not at some later collection
}
```

`SECURITY.md` → *A: Memory Safety* says what this does and does not guarantee.

## Vec<u8> for Serialization

Use `Vec<u8>` for all serialized data crossing FFI boundary:

```rust
// Serialize returns Vec<u8> (Uint8List in Dart)
pub fn serialize(&self) -> Result<Vec<u8>, LibSignalException> {
    // ...
}

// Deserialize takes Vec<u8> (List<int> in Dart)
pub fn deserialize(bytes: Vec<u8>) -> Result<PublicKey, LibSignalException> {
    // ...
}
```

## UUID Handling

A UUID crosses as a `String`, and Rust parses it:

```rust
let distribution_uuid = Uuid::parse_str(&distribution_id)
    .map_err(|e| LibSignalException::invalid_argument(format!("Invalid UUID: {e}")))?;
```

## Regenerating Bindings

After modifying Rust code in `rust/src/api/`:

```bash
make codegen
```

This runs `flutter_rust_bridge_codegen generate` using `flutter_rust_bridge.yaml` config.

**When to regenerate:**
- After modifying any `pub fn` or `pub async fn` in `rust/src/api/`
- After changing struct/enum definitions
- After updating upstream crate version (if API changed)

### `rust/src/api/` is the scanned directory — helpers belong outside it

Codegen walks `rust/src/api/` and turns what it finds there into FFI surface.
That makes the directory a declaration of intent, not just a folder: a module
put there for tidiness becomes part of the published bridge, and a type it
mentions has to be transferable.

So a helper that exists only to serve the bridge — a test double, a wrapper that
records what an upstream call actually did, anything a consumer should never
reach — goes at the **crate root** (`rust/src/<name>.rs`, declared in
`rust/src/lib.rs`), never in the `api` module tree. `flutter_rust_bridge.yaml`
names `rust_input` as a **module path** (`crate::api`), so what decides is
whether the module is reachable from that root — being declared in
`api/mod.rs` is what puts it in scope, not merely sitting in the folder.

The failure is quiet in the worst way. Codegen does not refuse the module — it
generates bindings for it, `lib/src/rust/` grows an API nobody designed, and
`rustContentHash` moves, so the change also looks like a deliberate FFI-surface
bump to every version check downstream. Whether it then compiles depends on the
helper's types, which means the mistake can ship as an accidental public API
rather than as a build error.

## Files to Reference

| Pattern | Reference File |
|---------|----------------|
| Opaque types | `rust/src/api/keys.rs` |
| Load, run, write back | `rust/src/api/session_cipher.rs` |
| Recording what libsignal wrote | `rust/src/recording_stores.rs` |
| UUID handling, group stores | `rust/src/api/group_session.rs` |
| Errors and their codes | `rust/src/api/error.rs` |

## Common Issues

### "method not found" after codegen

- Check that the method is `pub`
- Check that return types are supported by FRB
- Run `make codegen` after any Rust changes

### Callback lifetime issues

Ensure callbacks have `Send + Sync + 'static`:

```rust
load_session: impl Fn(String, u32) -> DartFnFuture<Option<Vec<u8>>> + Send + Sync + 'static,
```

### Type not transferable

Use `Vec<u8>` for complex types instead of trying to pass libsignal types directly.

### `block_on` panics

`futures::executor::block_on()` cannot run inside another `block_on` on the same
<<<<<<< before updating
thread: the inner call panics with `EnterError`. Await Dart's callbacks in the
`async fn` itself, and keep `block_on` for libsignal over its in-memory stores
(see *Load, Run, Write Back*).
=======
thread: the inner call panics with `EnterError`. In an `async fn`, await Dart's
callbacks instead.
>>>>>>> after updating

## Web/WASM Considerations

FRB automatically handles web platform differences, but keep in mind:

### RNG on Web
The `getrandom` crate uses Web Crypto API (`crypto.getRandomValues()`) on WASM.
Configuration in `rust/.cargo/config.toml`:
```toml
[target.wasm32-unknown-unknown]
rustflags = ['--cfg', 'getrandom_backend="wasm_js"']
```

### No Threading on WASM
- Avoid `parking_lot::Mutex` in hot paths on web
- Use single-threaded alternatives when possible
- FRB handles this automatically for most cases

### A JS handle inside an opaque type is not `Send + Sync`

FRB requires the types it exposes to be `Send + Sync`. A handle obtained from
the browser — anything wrapping a `JsValue`, such as a `web_sys` object — is
neither, because `JsValue` holds a raw pointer into the JS heap. Holding one in
a struct FRB exposes fails to compile with a `Send`/`Sync` bound error that
names a type you did not write.

The fix is a newtype whose safety argument is the target itself:

```rust
/// `wasm32-unknown-unknown` is single-threaded: there is no second thread for
/// this handle to be sent to, so the bound FRB requires is vacuously true.
/// This reasoning is target-specific and does NOT transfer to native code.
struct WebHandle(web_sys::SomeJsType);
unsafe impl Send for WebHandle {}
unsafe impl Sync for WebHandle {}
```

Keep it behind `#[cfg(target_arch = "wasm32")]` alongside the code that needs
it. The same struct on a native target would be an unsound `unsafe impl` rather
than a workaround, and nothing in the compiler would object.

### Building WASM
```bash
make build-web     # installs over the committed wasm/, which the example loads
make restore-web   # the committed module again; a local build is never committed
```

### WASM File Structure
The web module is two files, committed in `wasm/` and shipped in the package as
a Flutter web asset; nothing downloads them at build time:
- `libsignal_frb.js` - JavaScript glue code, declaring the global
  `libsignal_frb_wasm_bindgen` (`wasm_bindgen_name` in
  `flutter_rust_bridge.yaml`)
- `libsignal_frb_bg.wasm` - WebAssembly binary

`web_module.json` records the crate version and the SHA256 of each. `make
release` installs them from the attested native release (`make fetch-web`), and
`make verify-web` checks `wasm/` against the manifest.
