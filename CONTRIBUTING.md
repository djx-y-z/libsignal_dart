# Contributing to libsignal_dart

Thank you for your interest in contributing to libsignal_dart! This document provides guidelines and instructions for contributing.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Setup](#development-setup)
- [Making Changes](#making-changes)
- [Testing](#testing)
- [Submitting Changes](#submitting-changes)
- [Coding Standards](#coding-standards)
- [Advanced Development](#advanced-development)
- [Third-party notices](#third-party-notices)
- [Security Considerations](#security-considerations)

## Code of Conduct

Please be respectful and considerate of others. We expect all contributors to:

- Use welcoming and inclusive language
- Be respectful of differing viewpoints and experiences
- Gracefully accept constructive criticism
- Focus on what is best for the community

## Getting Started

### Prerequisites

- [Rust toolchain](https://rustup.rs/) (1.93.1+) — `rust-version` in
  `rust/Cargo.toml` is the authority; this is the same number, and
  `make check-msrv` keeps the two together
- [Dart SDK]( https://dart.dev/get-dart ) (^3.10.0) or Flutter
  (>=3.38.0) — `make setup` installs the pinned Flutter through fvm
- `make` (see **Windows Users** below)
- Git

Nothing here is needed to *use* the published package: consumers get a
precompiled native library through the build hook.

### Fork and Clone

1. Fork the repository on GitHub
2. Clone **your fork**, not this repository:
   ```bash
   git clone https://github.com/YOUR_USERNAME/libsignal_dart.git
   cd libsignal_dart
   ```
3. Add the upstream remote, so you can keep the fork current:
   ```bash
   git remote add upstream https://github.com/djx-y-z/libsignal_dart.git
   ```

## Development Setup

### Quick Setup

```bash
make setup
```

It checks that a Rust toolchain is present (and tells you where to get one if
not), installs fvm and the Flutter version pinned in `.fvmrc`, installs
protoc, then installs the Rust tooling the gates need — `cargo-audit`,
`cargo-deny` and `flutter_rust_bridge_codegen` at the exact version this
project pins.

Optional, per platform: `make setup-android` (cargo-ndk),
`make setup-web` (wasm-pack), `make setup-fuzz`
(nightly + cargo-fuzz).

### Verify Setup

```bash
# Every command this project has, with a one-line description each
make help

# The end-to-end check. Without the build, the tests load the released library
# and not the one from your Rust code
make build
make test
```

### Editor Setup (FVM)

`.fvmrc` and `.vscode/settings.json` are both committed, and `.fvmrc` sets
`"updateVscodeSettings": false` so that fvm manages neither of them.

`fvm install` warns on every run that it is not managing VS Code settings and
asks you to remove that setting. **Leave it as it is.** With fvm managing those
files, every `fvm install` — which `make codegen` triggers twice per run —
rewrites both, so each codegen leaves two modified files unrelated to the
generated bindings; and on a machine where fvm cannot create its own symlink it
writes an absolute, machine-local SDK path into a committed file. The warning is
cosmetic and fvm offers no way to silence it on its own.

On Windows, enable [Developer Mode][windows-dev-mode] before the first
`fvm install`: fvm needs it to create the `.fvm/flutter_sdk` symlink that
`dart.flutterSdkPath` points at.

[windows-dev-mode]: https://learn.microsoft.com/en-us/windows/apps/get-started/enable-your-device-for-development

### Windows Users

Every task in this project runs through `make`, which Windows does not ship.
Install it first:

- Chocolatey: `choco install make`
- Scoop: `scoop install make`
- Or work in WSL, with `make` installed there (`sudo apt install make`)

Then `make setup` as above.

### Project Structure

```
libsignal_dart/
├── lib/
│   ├── libsignal.dart       # public API — the only file consumers import
│   └── src/
│       ├── rust/            # FRB-generated bindings (do NOT hand-edit)
│       ├── protocol/        # SessionBuilder, SessionCipher
│       ├── groups/          # GroupCipher (sender keys)
│       ├── sealed_sender/   # SealedSenderCipher
│       ├── stores/          # Store interfaces and in-memory implementations
│       ├── security/        # SecureBytes, zeroize()
│       └── platform/        # Finding and loading the library or WASM module
├── rust/                    # The native crate
│   ├── Cargo.toml           # Dependencies, features, profiles, MSRV
│   ├── src/api/             # What FRB exposes; everything else is internal
│   └── fuzz/                # cargo-fuzz targets
├── wasm/                    # The released WASM module, committed
├── web_module.json          # Which release that is, with both files' SHA256
├── test/                    # Dart tests
├── hook/build.dart          # Build hook: downloads or finds the native library
├── scripts/                 # Automation — invoke through the Makefile
├── example/                 # Example app, with the integration tests
├── example_cli/             # Command-line example
└── Makefile                 # The single entry point for every task
```

Two of those are load-bearing conventions rather than layout: `lib/src/rust/`
is generated output that `make codegen` rewrites, so an edit there survives
exactly until the next run; and `scripts/` is called through `make`, which is
where the arguments and the environment each script expects are set.

## Making Changes

### Create a Branch

```bash
git checkout -b feature/your-feature-name
# or
git checkout -b fix/the-thing-that-is-broken
```

### Types of Contributions

- **Bug fixes** — with a test that fails before the fix
- **Documentation** — including the comments that explain why a constraint exists
- **Tests** — especially for a path only one platform reaches
- **Features** — please open an issue first
- **Performance** — with a measurement, not an argument

### Before You Start

For anything larger than a fix, open an issue and wait for a reply. This
project pins versions, caps constraints and gates releases on grounds that are
written down but not always obvious from the diff — a change can be correct and
still be wrong here, and finding that out in review is expensive for you.

## Testing

### Running Tests

```bash
# Run all tests
make test

# Run specific test file
make test ARGS="test/keys/private_key_test.dart"

# Run with verbose output
make test ARGS="--reporter=expanded"
```

### Testing in a real app

`make test` runs the library on the Dart VM. The integration tests under
`example/integration_test/` run it inside a Flutter app, on each platform the
package claims, so they also go through the build hook, the platform's way of
bundling a native library, and the loader. Build the library for what you are
running on first, or the hook downloads the last release:

```bash
make build && make test-example ARGS="-d macos"

make build-ios ARGS="--target aarch64-apple-ios-sim"
make test-example ARGS="-d <simulator id>"

make build-android ARGS="--target arm64-v8a"    # needs ANDROID_HOME and an NDK
make test-example ARGS="-d <emulator id>"

make build-web && make test-example-web CHROMEDRIVER=/path/to/chromedriver
make restore-web    # build-web installs over the committed wasm/; never commit it
```

**A new function in `rust/src/api/` needs a test there too.** Add it under
`capabilities/`, with `capability(...)` rather than `test(...)`.
`make coverage-example ARGS="-d <device>"` measures every bridged function from the
running app and fails on one nothing called, and CI runs it on every pull request
that changes the library, the example or the tooling around them.
A function the tests are not meant to call goes in
`scripts/src/example_coverage_policy.dart`, with the reason.

### Writing Tests

- Place tests in the `test/` directory
- Name test files with `_test.dart` suffix
- Test both success and error cases
- Include edge cases for cryptographic operations

Example test structure:

```dart
import 'package:test/test.dart';
import 'package:libsignal/libsignal.dart';

void main() {
  setUpAll(() => LibSignal.init()); // loads the native library

  group('Keys', () {
    test('IdentityKeyPair generation works', () {
      final keyPair = IdentityKeyPair.generate();

      expect(keyPair.publicKey, isNotNull);
      expect(keyPair.privateKey, isNotNull);
    });
  });
}
```

## Submitting Changes

### Commit Messages

Write clear, concise commit messages:

```
type: short description

Longer description if needed.

Fixes #123
```

Types:
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation only
- `test`: Adding or updating tests
- `refactor`: Code change that neither fixes a bug nor adds a feature
- `perf`: Performance improvement
- `chore`: Maintenance tasks

### Pull Request Process

1. Update your branch with upstream:
   ```bash
   git fetch upstream
   git rebase upstream/main
   ```

2. Push your branch:
   ```bash
   git push origin feature/your-feature-name
   ```

3. Create a Pull Request on GitHub

4. In your PR description:
   - Describe what the change does
   - Reference any related issues
   - Note any breaking changes
   - Include testing steps if applicable

5. Wait for review - maintainers will review and may request changes

### PR Checklist

Before submitting:

- [ ] Code follows the project's coding standards
- [ ] Tests pass locally (`make test`)
- [ ] Static analysis passes (`make analyze`)
- [ ] Code is formatted (`make format-check`)
- [ ] Both documentation gates pass (`make doc`, `make rust-doc`) — they BLOCK in CI
- [ ] If a `cfg(target_arch = "wasm32")` branch changed, `make test-web` passes
      (nothing else runs the crate's own browser tests, and it needs a
      chromedriver: `make test-web CHROMEDRIVER=/path/to/chromedriver`)
- [ ] A new function in `rust/src/api/` has a test in
      `example/integration_test/capabilities/` (`make coverage-example`)
- [ ] Generated bindings are regenerated and committed, never hand-edited
- [ ] New constraints, pins and caps carry a comment saying why
- [ ] Documentation is updated if needed
- [ ] CHANGELOG.md is updated for user-facing changes
- [ ] Commit messages are clear and follow conventions

## Coding Standards

### Dart Style

Follow the [Effective Dart](https://dart.dev/effective-dart) guidelines:

```bash
# Format code
make format

# Check formatting without changes
make format-check

# Run static analysis
make analyze
```

- Use meaningful variable and function names
- Add documentation comments for public APIs
- Keep functions small and focused

### Documentation

- Document all public APIs with `///` comments
- Include examples in documentation where helpful
- Keep comments up to date with code changes

### Memory Safety (FRB Architecture)

This library uses Flutter Rust Bridge (FRB) with libsignal-protocol (pure Rust):

- **Memory is managed automatically** by Rust's ownership system
- **No `dispose()` calls needed for correctness** - Rust drops resources when the
  owning Dart object is garbage-collected
- **But cleanup timing is not deterministic** - security-critical code holding
  secrets should still call `dispose()` explicitly to bound how long the secret
  lives in native memory (see `SECURITY.md` → A: Memory Safety)

When adding new Rust API functions:

- Wrap a libsignal type in a struct with a private `inner` field:
  flutter_rust_bridge makes such a struct opaque by itself, so Dart gets a handle
  and not the contents
- Return `Result<T, LibSignalException>` from every fallible function, so that
  Dart throws a `LibSignalException` with a `code` (see `rust/src/api/error.rs`;
  the Rust test `generated_bindings_use_no_other_error_type` fails on any other
  error type, `String` included)
- Use `DartFnFuture<T>` for async callbacks to Dart stores

Example Rust API:

```rust
pub struct PrivateKey {
    inner: NativePrivateKey,
}

impl PrivateKey {
    /// Generate a new random private key.
    #[flutter_rust_bridge::frb(sync)]
    pub fn generate() -> Result<PrivateKey, LibSignalException> {
        let key_pair = KeyPair::generate(&mut OsRng.unwrap_err());
        Ok(PrivateKey {
            inner: key_pair.private_key,
        })
    }
}
```

## Advanced Development

### Makefile Commands Reference

All development tasks should be done via Makefile. These are the ones a change
needs most often; `make help` lists them all:

| Command | Description |
|---------|-------------|
| `make setup` | Install all required tools (FVM, protoc, cargo-audit, cargo-deny, the FRB code generator) |
| `make setup-fvm` | Install FVM and project Flutter version only |
| `make setup-protoc` | Install protoc (Protocol Buffers compiler) |
| `make setup-rust-tools` | Install Rust tools (cargo-audit, cargo-deny, flutter_rust_bridge_codegen) |
| `make setup-web` | Install wasm-pack for web builds (optional) |
| `make setup-android` | Install cargo-ndk for Android builds (optional) |
| `make build` | Build the native library for this machine |
| `make build-web` | Build the WASM module into `wasm/` (`make restore-web` puts the committed one back) |
| `make test` | Run all tests |
| `make analyze` | Run static analysis |
| `make doc` | Dartdoc gate — fails on an unresolved doc reference |
| `make rust-doc` | Rustdoc gate — intra-doc links under `-D warnings` |
| `make test-web` | Run the crate's browser tests (headless Chrome) |
| `make test-example` | Run the integration tests in the example app, on a device — see [Testing in a real app](#testing-in-a-real-app) |
| `make test-example-web` | The same in a real browser (headless Chrome) |
| `make drive-example` | The same under `flutter drive`, for profile mode (AOT) |
| `make coverage-example` | Run them, then fail on a bridged function none of them calls |
| `make create-consumer` | Make a new app that depends on a published version |
| `make package-example-android` / `-ios` / `-macos` | Build the release app for what CI cannot run, and check the library is in it |
| `make rust-audit` | Check Rust dependencies for vulnerabilities |
| `make rust-deny` | Check their advisories, licenses and sources (cargo-deny) |
| `make rust-check` | Quick Rust type check (updates Cargo.lock) |
| `make rust-test` | Run the crate's own Rust unit tests |
| `make rust-clippy` | Lint the Rust crate — warnings are errors. Host target only |
| `make rust-clippy-web` | The same lint over the wasm32 half, which `make rust-clippy` cannot see — BLOCKS in CI |
| `make format` | Format code |
| `make format-check` | Check formatting |
| `make codegen` | Regenerate FRB bindings |
| `make check-new-libsignal-version` | Check for libsignal updates |
| `make check-template-updates` | Check for copier template updates |
| `make rust-update` | Update rust/Cargo.lock (also regenerates THIRD_PARTY_NOTICES.txt) |
| `make third-party-notices` | Regenerate THIRD_PARTY_NOTICES.txt from the dependency graph |
| `make verify-third-party-notices` | Verify THIRD_PARTY_NOTICES.txt matches the dependency graph |
| `make update-changelog` | Update CHANGELOG.md with AI (requires `AI_MODELS` + a key) |
| `make verify-frb-pins` | Verify every file names the same flutter_rust_bridge version |
| `make actionlint` | Lint the GitHub Actions workflows |
| `make publish-dry-run` | Check what pub.dev would get, its size limits included |
| `make release-frb` | Release the `libsignal_frb` native crate (stage 1) — see [Releasing](#releasing-two-stages) |
| `make release` | Release the Dart package to pub.dev (stage 2) — see [Releasing](#releasing-two-stages) |
| `make get` | Get dependencies |
| `make clean` | Clean build artifacts |

### Regenerating FRB Bindings

When modifying Rust API code in `rust/src/api/`:

```bash
# Regenerate Flutter Rust Bridge bindings
make codegen
make build   # or the tests refuse the old library, or load the released one

# Test the new bindings
make test
```

<<<<<<< before updating
Regenerate after anything in `rust/src/api/` changes — a signature, a type, an
enum variant, or a doc comment, which flutter_rust_bridge copies into the Dart
output verbatim. Commit the result: the bindings are checked in, and the runtime
asserts that its own flutter_rust_bridge version equals the one recorded in them.

Never hand-edit a generated file to fix a build. The next `make codegen` reverts
it, which turns a red build into a red build nobody can reproduce.

Regenerate after an update of libsignal too: see
[Upstream Changes](#upstream-changes) for its steps.

### Building Native Libraries

Native libraries are downloaded automatically by the build hook (`hook/build.dart`) during `flutter build` / `dart run`. You don't need to build them manually for most development work.

For development, build the native library from source and the hook picks it up
automatically — no marker needed. Build it with the make targets below, which stamp
it with the crate version and lock file: the hook refuses a local library that
carries no stamp, or another version's.
=======
Regenerate when you add, remove or change anything in `rust/src/api/` — a
signature, a type, an enum variant, or a doc comment, which flutter_rust_bridge
copies into the Dart output verbatim. Commit the result: the bindings are
checked in, CI compares them against what codegen produces, and the runtime
asserts that its own flutter_rust_bridge version equals the one recorded in
them.

Never hand-edit a generated file to fix a build. The next `make codegen`
reverts it, which turns a red build into a red build nobody can reproduce.

## Pull Request Process

1. Ensure all tests pass: `make test`
2. Ensure code is formatted: `make format-check`
3. Ensure no analyzer issues: `make analyze`
4. Ensure both documentation gates pass: `make doc` and `make rust-doc`
   (these BLOCK in CI — `dartdoc_options.yaml` promotes an unresolved
   reference to an error, and `make rust-doc` runs under `-D warnings`)
5. If you touched a `cfg(target_arch = "wasm32")` branch, run `make test-web` —
   nothing else runs the crate's own browser tests, and it needs a chromedriver:
   `make test-web CHROMEDRIVER=/path/to/chromedriver`. CI runs them in Firefox
   and Safari too, and so does `WEB_BROWSER=firefox` or `WEB_BROWSER=safari` here
6. Update documentation if needed
7. Update CHANGELOG.md with your changes
8. Submit a pull request

### Checklist

- [ ] Tests pass locally (`make test`)
- [ ] Formatting and analysis are clean (`make format-check`, `make analyze`)
- [ ] Both documentation gates pass (`make doc`, `make rust-doc`)
- [ ] Generated bindings are regenerated and committed, not hand-edited
- [ ] A new function in `rust/src/api/` has a test in
      `example/integration_test/capabilities/` (`make coverage-example`)
- [ ] CHANGELOG.md has an entry for anything a consumer can observe
- [ ] New constraints, pins and caps carry a comment saying why
- [ ] Commit messages describe the change and the reason for it

## Updating Native Library

### Automatic Updates (CI)

The CI automatically checks for new libsignal releases daily and creates PRs. The automation includes:
- Moving the tag in `rust/Cargo.toml`, the README badge, `CLAUDE.md` and
  `.copier-answers.yml`
- Updating `Cargo.lock` dependencies and `THIRD_PARTY_NOTICES.txt`
- Regenerating FRB bindings
- Raising the minimum Rust version when a crate of the new graph declares a
  higher one (`make check-msrv ARGS="--update"`), in `rust/Cargo.toml`, the
  `rust_version` answer and the docs, and saying so in the entry
- Attaching what upstream changed to the run, as the `update-evidence`
  artifact the PR links: the release notes, the range with its patches to the
  crates this package builds, the lockfile diff, the range of every git
  dependency from another repository that moved — which the upstream diff
  shows only as a version — and what the registry crates that moved and ship
  say in their own changelogs. `make update-evidence ARGS="--out <dir>"` writes the
  same locally. The build repair gives it to its agent, and the review of the
  PR to its own, whose comment says which of these files it opened
- Generating an AI-written CHANGELOG entry, when `AI_MODELS` names a model that
  has a key — see [Setting up AI Changelog](#setting-up-ai-changelog) below.
  Without one the PR is still opened and labelled `changelog-needed`, and the
  entry is written by hand.
- Saying, under *Merge without review?*, whether the update could be taken
  unread: only version strings moved in the crates this package builds (read
  off the upstream diff, so a protocol constant never passes), the FFI surface
  held, no other crate in `Cargo.lock` moved, and neither did the minimum Rust
  version. Otherwise it names what stands in the way. A report only — nothing
  merges on it yet, and a future merge job would also need green checks and no
  agent commits.

### Manual Updates
>>>>>>> after updating

```bash
# This machine
make build

# A device, a simulator or an emulator
make build-android ARGS="--target arm64-v8a"
make build-ios ARGS="--target aarch64-apple-ios-sim"

# Web/WASM
make build-web
```

**Build requirements (for source builds):**

| Platform | Build tooling |
|----------|---------------|
| Linux / macOS / Windows | Rust toolchain (rustup, cargo), protoc |
| Android | + Android NDK, cargo-ndk |
| iOS | + Xcode |
| Web | + wasm-pack |

<<<<<<< before updating
### Third-party notices

`THIRD_PARTY_NOTICES.txt` is generated from the resolved Rust dependency graph
and verified byte-for-byte in CI, in `build-libsignal.yml` and in both release
preflights. Regenerate it with `make third-party-notices` after any dependency
change — `make rust-update` already does. `make verify-third-party-notices`
prints the first differing line and the entries unique to each side, so a CI
failure is readable without reproducing it locally.

The crate set comes from `cargo tree --edges normal,build --target all`. The
`--target all` is load-bearing: with a specific triple, cargo still resolves
build-dependencies *and proc-macro subtrees* for the build host, so the file
would differ between a macOS, Linux and Windows contributor — with the crate
count sometimes unchanged, which makes the drift invisible in the summary. The
result over-attributes (build tooling, platform-gated crates a given build never
links); that is the deliberate trade for output that does not change with the
machine.

To re-validate completeness against an independent implementation:

```bash
cargo install cargo-about --locked --features cli   # the CLI needs that feature
cat > /tmp/about.toml <<'EOF'
accepted = ["MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause",
  "BSD-3-Clause", "ISC", "Zlib", "Unicode-3.0", "Unicode-DFS-2016", "CC0-1.0",
  "MPL-2.0", "OpenSSL", "BSL-1.0", "Unlicense", "AGPL-3.0", "CDLA-Permissive-2.0", "0BSD"]
targets = ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc",
  "aarch64-linux-android", "wasm32-unknown-unknown"]
ignore-build-dependencies = false
ignore-dev-dependencies = true
EOF
cargo about generate --config /tmp/about.toml --manifest-path rust/Cargo.toml \
  --format json --output-file /tmp/about.json
=======
# 5. Build the library, then test. Without the build the tests stop at a library
#    built before the update, or load the released one, which is still the
#    previous libsignal
make build
make test

# 6. Update CHANGELOG with AI (see "Setting up AI Changelog" below)
AI_MODELS=anthropic/claude-opus-5 ANTHROPIC_API_KEY=xxx \
  make update-changelog ARGS="--version v1.0.0"

# 7. Commit
git add .
git commit -m "chore: update libsignal to v1.0.0"
>>>>>>> after updating
```

Compare the crate names in `/tmp/about.json` with those in
`THIRD_PARTY_NOTICES.txt`: the only crate cargo-about should report that the
inventory omits is this repository's own crate, which is excluded on purpose.
Note that cargo-about resolves build-dependencies for the host exactly as a
per-target `cargo tree` does, so it validates the *contents*, not the
reproducibility.

### Setting up Coverage Badge

The CI automatically measures test coverage and can update a badge in your README. To enable this:

1. Create a **public** GitHub Gist at https://gist.github.com
   - Filename: `coverage.json`
   - Content: `{"schemaVersion":1,"label":"coverage","message":"0%","color":"red"}`
2. Copy the **Gist ID** from the URL (e.g., `https://gist.github.com/username/abc123` → `abc123`)
3. Create a **Fine-grained Personal Access Token** at https://github.com/settings/tokens?type=beta
   - Required permission: **Gists → Read and write**
4. Add as repository secret: Settings → Secrets and variables → Actions → New repository secret → `GIST_TOKEN`
5. Add as repository variable: Settings → Secrets and variables → Actions → Variables → New repository variable → `COVERAGE_GIST_ID` (value: the Gist ID from step 2)
6. Update `README.md`: put your Gist ID into the coverage badge line at the top

### Setting up the GitHub App

Several workflows open pull requests, file issues or push signed commits. None
of them uses the default `GITHUB_TOKEN` for that: a pull request opened with it
does not trigger workflows, which would leave the four-platform matrix — the
only oracle those pull requests have — silently absent.

1. Create a GitHub App (Settings → Developer settings → GitHub Apps) and install
   it on this repository
2. Repository permissions it needs: **Contents → Read and write**,
   **Pull requests → Read and write**, **Issues → Read and write**,
   **Workflows → Read and write** (the last one only if the automation may ever
   touch `.github/workflows/`, which template updates do)
3. Generate a private key and add it as a repository secret:
   Settings → Secrets and variables → Actions → New repository secret →
   `APP_PRIVATE_KEY`
4. Add the App's **Client ID** as a repository variable → `APP_CLIENT_ID`.
   This is the `Iv23li…` string on the App's page, **not** the numeric App ID
   shown beside it; `create-github-app-token` fails the mint if given the wrong
   one, and that failure takes out the only credential these workflows can write
   with.

### Setting up the repair and review agents

Two workflows run an agent: `repair-build.yml` attempts a fix when CI goes red
and reports when it cannot, and `ai-review.yml` reviews pull requests and leaves
one comment. Both are **off entirely** until an engine is named — an unset
`AGENT_ENGINE` produces a notice and no run, which is what an unconfigured
repository is supposed to look like.

1. Choose the engine: variable `AGENT_ENGINE` = `claude-code` or `opencode`
2. Name the model — there is deliberately no default:
   - `claude-code` → variable `AGENT_CLAUDECODE_MODEL`, secret
     `ANTHROPIC_API_KEY`
   - `opencode` → variable `AGENT_OPENCODE_MODEL` in `provider/model` form
     (an aggregator's model half carries its own slash, e.g.
     `openrouter/openai/gpt-5.6-luna`), and the provider's own key as a secret.
     Which variable that key is read from is `AGENT_OPENCODE_PROVIDER_ENV`,
     default `OPENROUTER_API_KEY`; `AGENT_OPENCODE_API_KEY` overrides it.
3. Optional: `REVIEW_AGENT_ENGINE`, `REVIEW_AGENT_CLAUDECODE_MODEL` and
   `REVIEW_AGENT_OPENCODE_MODEL` run the reviewer on a different model from the
   repair agent — worth having, since a reviewer drawn from the same family as
   the writer shares its blind spots. Each falls back to the `AGENT_*` setting.
4. Optional: `REVIEW_ALLOWED_BOTS`, a comma-separated list including your App's
   slug. Only the `claude-code` engine reads it, and without it that engine
   refuses to review pull requests opened by a bot — which is most of them here.
5. Optional, `opencode` only: `AGENT_OPENCODE_TITLE_MODEL`, in the same
   `provider/model` form, names the model OpenCode titles its sessions with.
   Unset, that call is not made at all — left to itself OpenCode picks a model
   from the provider's catalogue, another vendor's through the same key, and a
   title is thrown away with the runner. Both workflows check what it resolved.

Both agents hold no write credential: the job that runs the agent cannot reach
the repository, and the job that publishes runs no agent. Read the header of
either workflow before changing that split.

#### What the repair agent does on an update branch

`repair-build.yml` watches two things, and the second is the one worth knowing
about. When the update bot pins a newer upstream version and that version has
changed the shape of an API this package calls, the resulting pull request
cannot reach `main` — the checks that fail are required ones — so the breakage
never appears on the default branch and nothing watching `main` would ever see
it. The workflow therefore also looks at open, bot-authored pull requests and
repairs them **by committing to their own branch**.

Not every repair needs a model. When the update workflow could not RUN the
binding generator, it leaves the branch labelled `codegen-failed`; the repair
then simply runs it, commits whatever it writes, and removes the label. A model
is asked about such a branch only when the generator itself fails against the new
pin, which is what an upstream change of shape looks like from the inside. A
branch without the label, red for any other reason, goes to the model at once.

The repair does not wait for its schedule when an update breaks the build: the
update workflow's `repair-on-red` job waits for the new pull request's Tests
run, re-runs its failed jobs once if the first attempt is red, and dispatches
`repair-build.yml` when it stays red.

When a model is asked, one question decides the outcome: **is the value the
adaptation needs available in scope, or does it exist only at the caller?**
Available — a rename, a moved path, a narrowed type — and the agent repairs it
to green like any other fix. Caller-only, and this package's public API has to
widen, which changes every consumer's code. That is a breaking release and is
not an agent's decision, so it prepares the whole change (Rust, Dart, tests,
docs, CHANGELOG) and stops at the two things that are yours: confirming the
decision, and choosing the version number at release time. Nothing it writes
sets a version.

Whether the API moved is **measured** from the generated bindings rather than
taken from the agent's own account of it. The bindings are only half of the API,
though, so where the two disagree the pull request says so and waits for a
person.

Four labels carry state here, and one of them is a contract:

| label | meaning |
|---|---|
| `codegen-failed` | the bindings do not correspond to this branch's pin. A required check refuses the pull request while it is present, and this workflow is the only thing that removes it. |
| `compile-failed` | the update workflow's `make rust-check` failed against the new pin before the pull request opened. Older update pull requests stay open while it stands; an agent's commit removes it. |
| `agent-repaired` | an agent has committed to this branch. |
| `needs-decision` | the repair widened the public API, by the bindings or by its own account. Waiting on a person, not on more work. |

`agent-repaired` exists because of something that is not obvious: the repair
commits with the App token, so its commits are authored by the same bot as the
branch's own. Any automation that reasons about "were all the commits here the
bot's" — closing superseded update pull requests, for instance — will answer
yes and cannot tell a branch an agent has worked on from one it has not. That
label, and a `repair-build: <sha> (agent)` line in the commit message, are what
can. **A branch carrying it must not be closed automatically**: it holds
reasoning nobody has confirmed.

The reviewer **gates nothing** and has no verdict meaning "approved". Before
wiring it to anything that blocks a merge, measure its false-positive rate by
replaying merged pull requests through it — published measurements put roughly
four in five findings of this kind in the false-positive bin, and three runs
over one unchanged diff here produced three different lists.

### Setting up pub.dev Publishing

The publish workflow uses OIDC authentication to publish to pub.dev without tokens. This requires a one-time setup.

**On pub.dev** — automated publishing covers a package that is already there, so
publish the first version by hand: `make publish-dry-run`, then
`fvm dart pub publish` (`make publish` refuses to publish from a machine).

1. Open the package's **Admin** tab, `https://pub.dev/packages/libsignal/admin`
2. Under **Automated publishing**, click **Enable publishing from GitHub Actions**
3. **Repository**: `djx-y-z/libsignal_dart`
4. **Tag pattern**: `v{{version}}` — pub.dev refuses a pattern without
   `{{version}}`, and takes a version only from the tag it names
5. Check **Require GitHub Actions environment** and name it `pub.dev`. Without it
   pub.dev takes a publish from any workflow that runs on that tag, and the
   environment below gates only the job that names it.
6. Click **Update**

See [dart.dev/tools/pub/automated-publishing](https://dart.dev/tools/pub/automated-publishing) for details.

**On GitHub:** `make setup-repo-protections` creates the `pub.dev` environment
the publish workflow names, with you as its required reviewer, no bypass for
administrators, and entry only from `v*` tags. The publish job then waits for
your approval. [`.github/rulesets/README.md`](.github/rulesets/README.md) says
what else the command sets.
<<<<<<< before updating

## The flutter_rust_bridge pin

Six files can record it, and two of them are compared with `==` at runtime:
`frb_generated.dart` carries the version of the generator that produced it, and
`RustLib.init()` throws unless the runtime package's version is the same string.
So the constraint in `pubspec.yaml` is one version written as a range,
`>=X.Y.Z <X.Y.Z+1` — a caret admits versions that assert rejects, and a bare
`X.Y.Z` admits only the right one but makes the package unpublishable, because
`dart pub publish` warns that a single-version constraint "should allow more
than one version" and exits 65 on any warning.

The sixth, `rust/fuzz/Cargo.toml`, fails a different way and earlier. The fuzz
crate depends on `flutter_rust_bridge` directly *and* on the main crate by
path, so a stale pin there does not drift: cargo cannot resolve the two
together at all, and every fuzz target stops building. Nothing else notices —
`rust/fuzz` is its own workspace root, so no resolution under `rust/` passes
through it, and the `Fuzz` workflow runs only on `rust/**` pull requests and a
weekly cron, never on a push.

Two of the six are read only when they exist to be read: the bindings do not
exist until `make codegen` has run, and a fuzz crate that does not name
`flutter_rust_bridge` has none of the coupling above and nothing to check. A
manifest that *does* name it but writes the version in some other form is
neither — that is a failure, because a source the gate cannot read is not a
source that agrees.

`make verify-frb-pins` checks that every one of them that has something to say
agrees, and that the constraint is written in that form. It runs in CI on the
Linux leg and costs six file reads at most — no build, no network.

Moving the version means moving the five that are written by hand — the range in
`pubspec.yaml`, `FRB_CODEGEN_VERSION` in the `Makefile`, the `=` pin in both cargo
manifests and `frb_version` in `.copier-answers.yml` — then `make
setup-frb-codegen` and `make codegen`, which writes the sixth, the bindings. A
pull request that edits one of the six is wrong by construction, which is why
Dependabot is told to leave `flutter_rust_bridge` alone. Read `loadWebModule` in
`lib/src/platform/platform_web.dart` against the new version's own loader too, as
its comment asks.
=======
>>>>>>> after updating

## Releasing (two stages)

Releasing happens in **two independent stages**, each with its own command and git
tag — the `libsignal_frb` native crate and the `libsignal` Dart package
are versioned and released separately.

1. **Native crate (stage 1)** — from a clean, up-to-date `main`:
   ```bash
   make release-frb ARGS="--version X.Y.Z"
   ```
   Bumps `rust/Cargo.toml`, stamps the CHANGELOG highlight, and creates a
   **signed** commit + tag `libsignal_frb-X.Y.Z`, then pushes. The tag triggers
   the native build workflow, which builds and publishes the platform binaries.
   The commit/tag/push inherit your terminal, so you enter your signing passphrase
   interactively during the command.

2. **Dart package (stage 2)** — after the native build and the `Integration Tests`
   run it starts have succeeded:
   ```bash
   make release ARGS="--version X.Y.Z"
   ```
   Verifies that the stage-1 `libsignal_frb-<crate>` release exists, was built
   from this tree, and passed the integration tests, validates with a publish
   dry-run (on the clean, pre-bump tree), bumps `pubspec.yaml`,
   finalizes the CHANGELOG (`[Unreleased]` → `[X.Y.Z]` + compare links; no empty
   `[Unreleased]` is left behind — the next unreleased change recreates it),
   installs the web module the native build released for the crate version
   (`make fetch-web`: checksum and build attestation verified) with its
   `web_module.json`, checks the result against pub.dev's upload limits, which the
   dry run does not check, then creates a **signed** commit + tag `vX.Y.Z` and
   pushes.
   `publish.yml` publishes to pub.dev, after checking the tagged module
   against the release again.

   > **Do not delete the footer `[Unreleased]:` compare link** even when no
   > `## [Unreleased]` heading is present between releases — it is load-bearing
   > (the release scripts read it for the base URL and previous version, and the
   > next unreleased change re-references it). It is intentionally retained, not
   > stale.

**Order matters:** stage 1 must finish first — the published package's build hook
downloads the precompiled `libsignal_frb-<crate>` binary, so it must already
exist before you tag the pub.dev release.

> Automated libsignal update PRs **do not** bump the `libsignal_frb`
> crate or build binaries — dependency updates accumulate on `main` (tested from
> source in CI), and you cut a native release deliberately with `make release-frb`.

## Repository rulesets & tag protection

This repository should be guarded by GitHub **repository rulesets** and a
required-reviewer **environment**, so that a release of the native/crypto
library takes an Admin's tag and a reviewer's approval to publish. What that
does not hold against a collaborator with `write` is under *Residual risks* in
[`.github/rulesets/README.md`](.github/rulesets/README.md):

- **Signed commits** required on every branch except the bots' own —
  `dependabot/**`, `update-libsignal-*` and `update-template-v*`, which
  their bots rebase and force-push (configure SSH or GPG signing). What those
  bots push is signed by GitHub all the same, and it reaches `main` as a squash
  merge that GitHub signs.
- **`main`** protected (changes land via PR; force-push and deletion blocked).
- **Tags** — creating, moving and deleting tags is reserved to Admins, who also
  skip the ruleset's signature rule (the release scripts sign their tags). The
  release-triggering `libsignal_frb-*` / `v*` are the critical subset (they
  start native / pub.dev publishing).
- The **native-build publish** waits on a required reviewer (the `native-build`
  environment), mirroring the `pub.dev` environment that gates pub.dev publishing.

The maintainer runbook — what each ruleset does, exact `gh` commands to apply /
verify / roll back, and how to configure the `native-build` environment — is in
[`.github/rulesets/README.md`](.github/rulesets/README.md).

<<<<<<< before updating
## Security Considerations
=======
## Third-party notices

`THIRD_PARTY_NOTICES.txt` is generated from the resolved Rust dependency graph
and verified byte-for-byte in CI, in `build-libsignal.yml` and in both release
preflights. Regenerate it with `make third-party-notices` after any dependency
change — `make rust-update` already does. `make verify-third-party-notices`
prints the first differing line and the entries unique to each side, so a CI
failure is readable without reproducing it locally.
>>>>>>> after updating

This is a **cryptographic library**. Security is paramount.

### Reporting Security Issues

**Do not open public issues for security vulnerabilities.**

Report them privately, through
[a GitHub security advisory](https://github.com/djx-y-z/libsignal_dart/security/advisories/new).
[SECURITY.md](SECURITY.md) says what to include and when to expect an answer.

### Security Review Checklist

For cryptographic code changes:

- [ ] No hardcoded keys or secrets
- [ ] No key material in logs or error messages
- [ ] Cryptographic comparisons done via library methods (avoid raw byte comparison in Dart)
- [ ] Timestamps passed as `millisecondsSinceEpoch`, dates written with `DateTime.utc`
- [ ] Store writes durable before the ciphertext is sent / the plaintext is acted on
- [ ] Cipher operations serialized per address at the call site (a store-internal lock does not cover `load → ratchet → store`)
- [ ] Error handling doesn't leak sensitive information
- [ ] In-memory stores used only for testing (not production)

<<<<<<< before updating
### Upstream Changes
=======
`make verify-frb-pins` checks that every one of them that has something to say
agrees, and that the constraint is written in that form. It runs in CI on the
Linux leg and costs six file reads at most — no build, no network.

Moving the version means moving every copy that is written by hand — the range in
`pubspec.yaml`, `FRB_CODEGEN_VERSION` in the `Makefile`, the `=` pin in every
cargo manifest that carries one and `frb_version` in `.copier-answers.yml` — then
`make setup-frb-codegen` and `make codegen`, which writes the last, the bindings.
A pull request that edits one of them is wrong by construction, which is why
Dependabot is told to leave `flutter_rust_bridge` alone. Read `loadWebModule` in
`lib/src/platform/platform_web.dart` against the new version's own loader too, as
its comment asks.

## Makefile Commands Reference

`make help` prints every target with a one-line description and is the list
that cannot go stale. These are the ones a change usually needs:

| Command | What it does |
|---------|--------------|
| `make setup` | Install the toolchain: fvm + pinned Flutter, Rust tools, FRB codegen |
| `make codegen` | Regenerate the bindings under `lib/src/rust/` |
| `make build` | Build the native library for this machine |
| `make test` | Run the Dart test suite |
| `make test-example` | Run the integration tests in the example app, on a device — see [Testing in a real app](#testing-in-a-real-app) |
| `make test-example-web` | The same in a real browser (headless Chrome) |
| `make drive-example` | The same under `flutter drive`, for profile mode (AOT) |
| `make coverage-example` | Run them, then fail on a bridged function none of them calls |
| `make create-consumer` | Make a new app that depends on a published version |
| `make package-example-android` / `-ios` / `-macos` | Build the release app for what CI cannot run, and check the library is in it |
| `make analyze` / `make format-check` | The two gates CI runs on every platform |
| `make doc` / `make rust-doc` | The documentation gates — both BLOCK in CI |
| `make rust-clippy-web` | Clippy over the wasm32 half of the crate — BLOCKS in CI. `make rust-clippy` is host-only and cannot see it |
| `make rust-check` / `make rust-clippy` / `make rust-test` | The Rust gates |
| `make rust-audit` / `make rust-deny` | Advisories, licences, sources |
| `make third-party-notices` | Regenerate the notice inventory CI verifies |
| `make clean` | Remove build artifacts, including `rust/target` |
>>>>>>> after updating

This library wraps [libsignal](https://github.com/signalapp/libsignal). When updating libsignal:

**Automatic (CI):** A daily workflow checks for new libsignal releases and creates a PR with all updates automatically.

**Manual update:**

1. Review the libsignal changelog for security fixes
2. Update the version in every file that names it:
   ```bash
   make check-new-libsignal-version ARGS="--update"
   ```
3. Update Cargo.lock — this also regenerates `THIRD_PARTY_NOTICES.txt`, which
   is derived from the dependency graph and verified against it in CI:
   ```bash
   make rust-update
   ```
4. Regenerate the FRB bindings. No difference means the FFI surface did not move:
   ```bash
   make codegen
   ```
5. Update CHANGELOG.md (requires `AI_MODELS` plus a key for each provider it
   names — there is no default list):
   ```bash
   AI_MODELS=anthropic/claude-opus-5 ANTHROPIC_API_KEY=your_key \
     make update-changelog ARGS="--version vX.Y.Z"
   ```

   What the entry is classified against lives in
   `.github/agent-prompts/changelog-scope.md` — this repository's own statement
   of what it binds and exposes. A template update never overwrites it, so keep
   it current: an upstream change that cannot be tied to something named there
   is invisible to this package's users, and a stale list is how somebody
   else's release notes end up described as our features.
6. Build the library, then test all protocol operations. Without the build the
   tests stop at a library built before the update, or load the released one,
   which is still the previous libsignal:
   ```bash
   make build
   make test
   ```

> Updating the dependency does **not** bump the `libsignal_frb` crate version or
> build native binaries — that is a separate, deliberate step. When you are ready
> to ship, cut the release with `make release-frb` (see [Releasing](#releasing-two-stages)).

## Questions?

- Open an issue for general questions
- Check existing issues before creating new ones
- Be patient - maintainers are volunteers

Thank you for contributing!
