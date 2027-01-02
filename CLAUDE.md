# libsignal - Claude Code Configuration

## Important Rules

**ALWAYS use Makefile commands.** Never call scripts directly via `fvm dart run scripts/...`. The Makefile is the single entry point for all operations.

```bash
# Correct - pass arguments via ARGS variable
make test
make analyze ARGS="--fatal-infos"
make check-new-libsignal-version ARGS="--update"

# Wrong - never do this
fvm dart run scripts/check_new_upstream_version.dart --update
make test test/keys/  # make interprets test/keys/ as target!
```

## Available Makefile Commands

### Setup
```bash
make setup                        # Full setup (FVM + Rust tools + protoc)
make setup-fvm                    # Install FVM + Flutter only
make setup-rust-tools             # Install Rust tools (cargo-audit, cargo-deny, frb_codegen)
make setup-frb-codegen            # Install the pinned flutter_rust_bridge_codegen
make setup-protoc                 # Install protoc (Protocol Buffers compiler)
make setup-web                    # Install web build tools (wasm-pack)
make setup-android                # Install Android build tools (cargo-ndk)
make setup-repo-protections       # Apply the rulesets (.github/rulesets/), the repository settings and the two release environments
```

### Code Generation
```bash
make codegen                      # Generate Dart bindings from Rust code
```

**Note:** `make codegen` automatically creates a `.skip_libsignal_hook` marker file to prevent Build Hooks from downloading libraries during codegen. The marker is automatically removed after completion.

### Build
```bash
make build                              # Build for current platform (always release)
make build ARGS="--target <target>"     # Build for specific Rust target
make build-android                      # Build for Android (all ABIs)
make build-android ARGS="--target arm64-v8a"  # Build for specific Android ABI
make verify-android-alignment           # Check the built .so files are 16 KB-aligned
make build-ios                          # Build for iOS (device + both simulators)
make build-ios ARGS="--target aarch64-apple-ios-sim"  # Build for one iOS target
make build-web                          # Build WASM, install it in wasm/ (restore-web undoes)
make fetch-web                          # Install the released module of the crate version (verified)
make verify-web                         # Check wasm/ against web_module.json (offline)
make verify-web-release                 # ...and against the attested release (needs gh)
make restore-web                        # Put the committed wasm/ back
make check-web                          # Check wasm/ fits this tree before a web run
```

`ARGS` reaches `build-android` **after** the `build` word, and that is
deliberate: cargo-ndk's own options (`--target arm64-v8a`) are recognised
anywhere on the line, cargo's are not, so this position takes both kinds and the
other one takes only cargo-ndk's.

⚠ **The 16 KB alignment of the Android libraries comes from `cargo-ndk`, not
from the NDK.** cargo-ndk passes `-Wl,-z,max-page-size=16384`; artefacts built
with r26 and r28 measure `p_align=0x4000` alike. Google Play has required it of
an app's bundled native libraries, for apps targeting Android 15 or later, since
1 November 2025 — so a cargo-ndk that stopped passing the flag would not break
anything here, it would make **consumers'** apps unpublishable. The version is
therefore pinned by hand in every job that runs it (`build-libsignal.yml`,
`test-reusable.yml` and `integration-reusable.yml`, together — a gate on a
different tool than the release is not a gate, and a test of a library built
differently is a test of that one), and `make verify-android-alignment` measures
the result rather than trusting the pin. The first two run it.

⚠ **The Apple libraries are linked with `-headerpad_max_install_names`, by
`rust/build.rs`.** `dart run`, `dart test` and `flutter test` copy the dylib into
the consuming project and rewrite its install name to the copy's absolute path;
without the flag the header has room for a path of about 180 characters, and the
rewrite fails beyond it ("larger updated load commands do not fit"). A build
script and not `rust/.cargo/config.toml`, because `make build` runs cargo from
the repository root, where that file is not read — the trap the wasm32 lint
below works around with `cd rust` — and a `RUSTFLAGS` in the environment would
replace it. `make verify-release-artifacts` refuses a Mach-O library with room
for fewer than 1,024 characters, so a lost flag fails the release rather than a
consumer's build.

⚠ **The web's WASM module is committed, in `wasm/`, and `web_module.json`
records which release it is** — the crate version and the SHA256 of both files.
pubspec.yaml declares `wasm/` as a web-only Flutter asset, so Flutter bundles
the module into every web app that depends on the package (and, before Flutter
3.41, which ignores `platforms:`, into native builds too, which never load it),
and `init()` loads it from `assets/packages/libsignal/wasm/`. No build hook is
involved on the web.

- `make release` (stage 2) installs the module the native build released for the
  crate version (`make fetch-web`: checked against the release's checksums file
  AND its build attestation, bound to the release tag and the build workflow;
  gh 2.68.0 or later) and commits it with the release. publish.yml checks the tagged module against
  the release again before the upload (`make verify-web-release`).
- Every CI run checks that `wasm/` holds what `web_module.json` records and
  nothing else (an empty `.gitkeep` aside), and that it is the module released for the crate version the
  manifest names, build attestation included (`make verify-web-release`). A
  WASM diff cannot be reviewed, so a pull request that swaps the module has to
  change the manifest as well, and that is text. Publishing also holds the
  manifest to the crate version in `rust/Cargo.toml` (`ARGS=--current`).
- `make build-web` builds the module (stamping `rust/target/wasm32/` with the
  crate version and a copy of `rust/Cargo.lock`) and installs it over the
  committed one, so the example loads this tree's Rust. `git status` shows it,
  and it is never committed (the pre-commit hook refuses a commit whose
  `wasm/` is not what its `web_module.json` records): `make restore-web` puts
  the committed module back. `make check-web`, which `make test-example-web` runs
  first for example/, accepts either the committed release of the crate version or a
  local build stamped with the tree's crate version and lock file: one from
  older Rust under the same version and lock file passes, as on the native
  side.

⚠ **Between stage 1 and stage 2, `wasm/` holds the previous release's module**
while `rust/Cargo.toml` already names the new crate: the stage-1 tag is built
before any module of its version exists. `make check-web` refuses that state,
so build the module (`make build-web`) or fetch it (`make fetch-web`, once the
release exists), and put the committed one back (`make restore-web`) before
`make release`, which refuses a changed `wasm/`.

⚠ **The module's global is `wasm_bindgen_name` in `flutter_rust_bridge.yaml`**
(`libsignal_frb_wasm_bindgen`), not wasm-bindgen's `wasm_bindgen`, which is every
package's: with that, two packages built from this template could not load in
one web page. `make codegen` writes the name into the bindings, which read the
module by it (`wasmBindgenName` in `lib/src/rust/frb_generated.dart`), and `make
build-web` takes it from them for the loader script's global, declared with
`var`: a property of `window`, where the bindings look, so `init()` runs nothing
through the `Function` constructor and a page needs no 'unsafe-eval'. Changing
the name takes `make codegen` and a new crate release: `make fetch-web`, and so
`make release`, refuses a released module whose script declares another one,
and `make verify-web` and CI refuse such a committed module.
flutter_rust_bridge's worker pool, which runs bridged functions that are
neither `#[frb(sync)]` nor `async`, keeps reading `wasm_bindgen`: this web
build has no threads for it, so keep functions the web calls sync or async.

⚠ **On the web, an object of Rust's is freed in the module of its own page, and
`lib/src/platform/rust_api_web.dart` sees to that.** The bindings look the module
up on `window` at every call, and Chrome runs the finalizers of a page that was
reloaded or left once the next one has taken its place: they then changed the
memory of the new page. So the functions that free an object are taken off the
module, and only this page's bindings have them. `make codegen` writes the list
they need, one function for each type that Rust hands out, into
`rust_api_web_generated.dart` beside it, and `test/platform/rust_api_web_test.dart`
compares that list with the bindings. It is not under `lib/src/rust/` because `make
release` holds that folder to the tag of the native crate. `rust_api_web.dart` also
gives each page a channel of its own for the calls that Rust makes to Dart.
flutter_rust_bridge gives it the same name in every tab, so these calls came to all of
them. A `StreamSink` still has that fault.

⚠ **`make build` stamps the host library the same way, in
`rust/target/release/.crate-version`, and the hook refuses a local library
whose stamp is missing or disagrees**, with a `HookException` that names what to
do: a library left over from an earlier crate loads silently, and once the
way values cross the bridge has moved, its calls fail in ways nothing names. A
library built before the stamp existed, or by a bare `cargo build`, is refused:
run `make build`, or delete `rust/target/release/` to use the released library.
So after `make release-frb` bumps the crate, `make test` needs a `make build`
first.

⚠ **A cross build is read too, under the same rules:** a target other than the
host reads `rust/target/<triple>/release/`, and `make build-android`,
`make build-ios` and `make build ARGS="--target <triple>"` stamp that directory.
It is what lets a pull request run its own Rust on an emulator or a simulator:
without it those targets could only load the last release, so a test there would
pass over code the pull request had replaced. The flip side is the same refusal:
a cross build from a `cargo` line, or one left over from before the stamp, stops
the app's build until you rebuild it or delete it. The host's own triple is the
exception: the host reads `rust/target/release/` alone, so a `--target` build for
it is stamped and never read — build the host with a plain `make build`. A consumer
never reaches any of this, `rust/target/` not being in the published package.

⚠ **Each stamp comes with `.cargo-lock`, a copy of the `rust/Cargo.lock` the
build was made from, and the hook refuses a local build whose copy differs from
the lock file in the tree.** An upstream update moves the dependencies while the
crate version stays put — the crate moves at release time — so a build made
before the update used to pass the version check and run the previous upstream
code. After any change to the lock file, build again; a build from before the
copy existed is refused the same way. `make build` also drops the hook's cached
result for this package, `.dart_tool/hooks_runner/libsignal/`: when the
hook last ran without a host build here, it downloaded the released library and
declared only `rust/Cargo.toml`, so `dart test` kept loading that download after
the build. It drops the example's too, and Flutter's stamps above it — the hook's
target, `dart_build` to Flutter 3.44 and `build_hooks` with `link_hooks` from
3.47, and `install_code_assets`, which on 3.38 can put the last device build's
library into a simulator app.

### Web

```bash
make test-web                     # Browser suite: headless Chrome, real DOM APIs
make test-web CHROMEDRIVER=/path/to/chromedriver   # pin the driver (see below)
make test-web WEB_BROWSER=firefox GECKODRIVER=/path/to/geckodriver
make test-web WEB_BROWSER=safari  # on a Mac, after `sudo safaridriver --enable`
make test-web ARGS="--release"    # release profile, when the suite gets slow
make test-web ARGS="-- --nocapture"                # show console::log output
```

`make test-web` runs the crate's own browser tests (`#[wasm_bindgen_test]`), and
nothing else does. `make test` is the Dart VM, and `make build-web` builds without
running. `make test-example-web` does run the module, called from Dart in a real
app, so it reaches a `cfg(target_arch = "wasm32")` branch only where a bridged
function goes through one. Such a branch is a *different implementation* of the
same function rather than the same code on another host, so it needs a test here
that pins what it returns.

⚠ **A green Chrome says nothing about Firefox or Safari.** Each brings its own
storage, locks, cryptography and WebAssembly. `test-reusable.yml` runs the suite
in Chrome, and `web-engines.yml` in the other two, on changes to the Rust code.
Safari's driver opens private windows only, where storage is kept in memory and
takes no blobs.

⚠ **`web-engines.yml` runs the tests again when none of them had begun**, three
times in all, and leaves a warning on the run: a page in Safari can stand at
"Loading Wasm module..." until the limit. A test that failed, or did not end,
fails the job at once, and so do a build that failed and a driver that did not
start. To see it work, `gh workflow run web-engines.yml --ref <branch> -f
stall=true` gives the first try no time: the run is to pass, with that warning.

⚠ **Pin the driver.** wasm-pack looks for one on `$PATH` and otherwise DOWNLOADS
THE LATEST — an unpinned network fetch on every run. So name it, in
`CHROMEDRIVER` or `GECKODRIVER`; Safari's comes with macOS. CI resolves the
runner image's preinstalled driver and fails closed if there is none.

⚠ **That pins the DRIVER and not the BROWSER, and a green run is no evidence
otherwise.** With no `webdriver.json` and no `WASM_BINDGEN_TEST_WEBDRIVER_JSON`,
the test runner sends empty capabilities and ChromeDriver launches whatever
Chrome is installed. To pin it, point that variable at a file carrying
`{"goog:chromeOptions": {"binary": "<browser path>"}}`; the run then prints `Ok`
instead of `Not found` under "Try find webdriver.json". `Ok` alone only proves
the file was READ — check that a deliberately bad path fails, or the pin may be
parsed and dropped.

⚠ **A mismatched driver does not necessarily fail loudly**, so "it went green"
does not mean the driver matched the browser.

⚠ **`WASM_BINDGEN_TEST_TIMEOUT` is raised to 120 s in the Makefile.** The
browser runs every test on one JS thread, so a test that blocks it starves the
callbacks every concurrently-driven test is waiting on. The failure that
produces names whichever test was scheduled LAST rather than the slow one, so it
reads as a hang somewhere unrelated.

```bash
make run-example-web              # build-web, then run example/ in Chrome
make run-example-web ARGS="--web-port=5599"        # flags reach flutter run
```

`make run-example-web` serves the example the module `make build-web` has just
installed in `wasm/`, through the package's assets: no hook, so no build stamp
from a run for another platform can stand in its way.


### The example app (the package in a real Flutter app)

```bash
make test-example ARGS="-d macos"            # Integration tests on a device
make test-example-web                        # ...in a real browser (debug, DDC)
make test-example-web ARGS="--release"       # ...what a consumer ships (dart2js)
make drive-example ARGS="--profile -d macos" # ...in AOT, under flutter drive
make test-example-ci ARGS="--attempts 3 -- -d <device>"  # As CI runs them: see below
make coverage-example ARGS="-d macos"        # ...then fail on a bridged function none calls
make verify-example-coverage                 # That check alone, over the last run
make verify-example-library ARGS="--built"   # Check the run loaded the library it meant to
make create-consumer VERSION=9.0.0           # A new app that uses the package from pub.dev
make test-example EXAMPLE_DIR=build/consumer ARGS="-d macos"  # ...and any target on it
make package-example-android                 # Release APK: all ABIs bundled, ELF 16 KB aligned
make package-example-ios                     # iPhone and simulators: each library in its app
make package-example-macos                   # Universal app: both architectures in it
```

`make test` runs the library on the Dart VM. This runs it inside an app, so it goes
through what a consumer's build goes through: the build hook, the platform's way of
bundling a native library, the loader, the wasm module with the Dart half compiled
for the web, and the library actually executing on that platform's architecture.
The tests are `example/integration_test/`, one entry point (each test file is its
own build, install and launch on a device) with the families under `capabilities/`.

**The tests are ours; the harness is the template's.** `libsignal_test.dart`,
`capabilities/`, `support/party.dart`, the coverage policy
`scripts/src/example_coverage_policy.dart` and
`test/scripts/example_coverage_bindings_test.dart` are this project's, and no
template update touches them. The last holds the coverage check's parser to this
project's bindings, which the template's test of it cannot name.
`support/harness.dart`, `test_driver/integration_test.dart`,
the scripts and the workflows came with `enable_integration_tests` and stay under
the template's management: change them there, not here.

**Which library it loads is the hook's choice, so build first:** `make build` for
the host, `make build-android` / `make build-ios` for a device. With none of those it
downloads the release of the crate version in `rust/Cargo.toml`, which is how CI
tests a release. The browser loads `wasm/` instead: `make build-web` puts this
tree's module there, and `make test-example-web` accepts only a local build
stamped with this tree's crate version and lock file, or the committed release
of the crate version (`make check-web`).

⚠ **A new bridged function needs a test here, or `make coverage-example` fails.**
That is what keeps "every capability of the library" true as the library grows: it
is measured, from the coverage of the running app, over every `crateApi*` function
in `lib/src/rust/frb_generated.dart`. The ones not called on purpose are listed
with a reason in `scripts/src/example_coverage_policy.dart`, which also holds the
hand-written lines to a floor, because a new class over already-covered bridged
functions moves nothing else it can see.

⚠ **Declare a test with `capability(...)`, not `test(...)`, and do not initialize in
`setUpAll`.** Under `flutter drive`, the only way to run this on the web, the host
reads `testWidgets` outcomes only: a plain `test` can fail with the run green, and a
`setUpAll` that throws leaves no tests and no failure, which reads as success.
`capability` runs `LibSignal.init` first, inside its own limit: the entry point
hands it over through `declareCapabilities`, which also declares the watchdog's
self-test first, on the web two checks of how the module is loaded and used, and,
last, the test that hands the count of what ran to
`test_driver/integration_test.dart`, whose absence fails the run.

⚠ **`pump` and `pumpAndSettle` can hang the app test forever.** A live test draws
only when pumped, `pump` waits for a frame, and an app told it is hidden draws none:
a desktop window covered by another one is enough. It waits with
`scheduleForcedFrame` in a loop with a deadline instead, under
`LiveTestWidgetsFlutterBindingFramePolicy.fullyLive`.

⚠ **Opaque arguments can be taken by value.** `IdentityKeyPair.fromKeys` and the
like dispose the Dart objects they are given, and the next use throws
`DroppableDisposedException`. Pass a clone or use them last.

**CI:** `integration.yml` runs `integration-reusable.yml` on pull requests and
pushes to main that change what it reads (from the tree; the paths are in
`integration.yml`), after the native build of a release tag (on the
released binaries), and weekly (from pub.dev, on the newest Flutter, with the
tests of that version's tag; a version whose tag has none is not run).
`make release` will not tag before
the run on the released binaries has passed, and `publish.yml` runs it as a gate
before its upload and twice more after it. What no hosted runner can execute —
Android on ARM, an iOS device, x86_64 on anything Apple — is only checked to
bundle. None of these are required checks yet.

⚠ **The emulator and simulator steps are the flaky part, never the package, so CI
judges each run on what the app reported** (`make test-example-ci`, in
`scripts/src/example_run.dart`). Measured on the branch that added them: an iOS
simulator's first boot can leave the app unconnected (4 runs in 18), and the API 36
image with 16 KB pages failed 4 runs in 14, four different ways. A test that failed
fails the job at once and is never run again, and so does an app that crashed, read
from Android's crash log or from the report macOS writes for a simulator's app: a
test that fails now and then turns the run red instead of passing on a retry.
macOS can write that report after its run was judged, so the reports are read once
more after the last run, back to the first one's start; one written after the step
has ended is still missed. Only
a run that never got that far runs again — the app never connected or never
started the tests, the device or the connection went away — three times in all,
the third on a rebooted simulator, or each on a new emulator; each leaves a
warning on the run. `flutter test --file-reporter json:` is what tells them apart:
a test that failed in the app has an error event of its own, one the app never
finished has none. The script reads that file while the run goes and writes the
failure down at once, because CI stops a try at its time limit without asking it:
read only at the end, a try stopped after a test had failed would count as one
that never finished, and run again. Under `flutter drive` the driver prints a line
when the app answers, so keep `writeResponseOnFailure` in
`test_driver/integration_test.dart`. The 3-minute limit inside each capability is
a test's failure too: a slow emulator can turn one red, and that is the side to
err on.

⚠ **A run that has not started a test 5 minutes after the app was built did not
finish, and is ended there** (`launchLimit`, from the line flutter prints, `Xcode
build done.` or `✓ Built build/…`; `startLimit`, 20 minutes from the run's start,
when that line never comes). Measured over 204 runs in CI: the first test came 3
to 13 seconds after that line on an emulator and 10 to 95 on a simulator, and the
17 runs that never got there stood still after it — iOS apps that never
connected until flutter gave up 12 minutes on, installs that hung until the
step's limit, once for 54 minutes. A first run on a fresh simulator takes up to 9
minutes to its first test, nearly all of it the build, which is why the limit
counts from the build's end.

⚠ **A hang in the app fails the run after 8 minutes, and the watchdog behind it is
the host's, not the app's.** Both of a test's own limits, the 3 minutes and the
6-minute backstop, are timers of the app's isolate, and a call that blocks the
isolate keeps either from firing; so does the driver's 20 minutes under `flutter
drive`, which the app enforces too (the host only prints a warning). So `make
test-example-ci` reads the run as it goes — the JSON under `flutter test`, the
line the app prints as each test starts under `flutter drive` — and a run that has
not moved for `stallLimit`, 8 minutes, once its tests have started, has stopped.
It asks the device: the app still running on a device that answers is `failed`,
written down before anything else and never run again; with the app or the
device gone, the run did not finish. Then the app's threads go to the log —
`sample` for a simulator, `debuggerd -b` through `su` on an emulator, since
neither image CI uses gives `debuggerd` to the shell — and it ends the app, and
flutter with it. Without this, an Android hang was retried as an emulator's
fault, and one that came now and then ended green. A connection to the app that
died without a word, the device and the app still up, would read as a hang too:
none was seen in 226 tries, and the threads in the log tell the two apart (a
heartbeat from the app is the next step if one ever is). ⚠ Once the app is
stopped, `flutter test`'s own reporter ticks ✅ every test left, the ones that
never ran included, then says "No tests were found" (exit 79): read the
annotation, which is the verdict. To see it work, `gh workflow run
integration.yml --ref <branch> -f hang=true` adds a test that blocks the app: the
Android and iOS jobs are to fail on it, saying the app sent nothing for 8 minutes
(API 24 under `flutter drive`, the others under `flutter test`). The run is titled
`Watchdog self-test: …`, which `make release` never counts. Run it again after a
Flutter update.

⚠ **An Android job whose log stops at "Installing" did not fail on the package.**
The install never returned, before any code of the app had run: re-run the job.
Up to template v4.30.0 one API 24 job in six met it since adb 37.0.3 came out on
2026-11-19. It is adb's streamed install, measured on 2026-12-26 on 20 machines
with two installs of each kind: it hung on 7 of them, and `--no-streaming` on none.
Flutter has no option for that, so on API 24 the job puts a script in adb's place
that adds it.

⚠ **An Android job prints its runner image first.** GitHub has served two at once,
and on the smaller one (72 GB, `/tmp` in a 7.7 GB tmpfs) API 36 failed with "No
space left on device" while unpacking its system image. Temporary files go to the
disk since.

### Rust Quality
```bash
make rust-check                   # Check Rust code compiles
make rust-check-ios               # Type-check the 3 iOS targets (CI: Type-check (iOS))
make rust-test                    # Crate unit tests (CI: Linux x86_64 leg)
make rust-clippy                  # Lint Rust code with clippy (warnings = errors)
make rust-clippy-web              # The same lint over the wasm32 half (GATE)
make rust-doc                     # Rustdoc GATE: intra-doc links, -D warnings
make rust-geiger                  # Unsafe-expression census (DIAGNOSTIC, not gated)
make rust-audit                   # Audit Rust dependencies for vulnerabilities
make rust-deny                    # Check advisories/licenses/sources (cargo-deny)
```

`make rust-test` is not just scaffolding: it carries the SSv2 fan-out
differential tests (`rust/src/ssv2_equivalence_tests.rs`, the only thing pinning
our byte layout to upstream's) and `release_profile_must_not_abort_on_panic`,
which reads `rust/Cargo.toml` to keep `panic = "abort"` out of the shipped
profile — abort skips unwinding, and unwinding is what runs every
zeroize-on-Drop in the crate.

It also carries `rust/src/session_equivalence_tests.rs`, which runs each
session operation through the bridge and through libsignal's own API from the
same snapshot and requires the same outcome, writes and state. It is the check
that catches an upstream release changing what happens *inside* a call the
bridge wraps — the v0.106.0 failure, which no signature showed. When it fails
on an update, the bridge no longer follows libsignal: fix the bridge, not the
test.

### Fuzzing
```bash
make setup-fuzz                   # One-time: install nightly + cargo-fuzz
make fuzz-list                    # List available fuzz targets
make fuzz-seed                    # Generate the seed corpus (rust/fuzz/corpus/)
make fuzz ARGS="keys -- -max_total_time=60"  # Run a target
```

Fuzz targets live in `rust/fuzz/fuzz_targets/`; the seed generator is
`rust/fuzz/examples/gen_corpus.rs`. A `Fuzz` CI workflow runs a smoke pass on
`rust/**` PRs and a longer weekly pass. See `SECURITY.md` for the coverage table.

### Dart Quality
```bash
make test                                # Run all tests
make test ARGS="test/libsignal_test.dart"  # Run specific test file
make coverage                            # Run tests with coverage report
make analyze                             # Run static analysis
make analyze ARGS="--fatal-infos"        # Strict analysis
make format                              # Format Dart code
make format-check                        # Check formatting without changes
make doc                                 # Generate documentation (FAILS on unresolved doc refs)
```

**`make doc` is a gate, not just a generator.** `dartdoc_options.yaml` promotes
`unresolved-doc-reference` to an error, so the target exits non-zero when a
docstring references a symbol dartdoc cannot resolve, and CI runs it. This
matters because `lib/src/rust/` is generated from the Rust docstrings in
`rust/src/api/`: a Rust intra-doc reference (``[`Type::method`]``) is copied
verbatim and reaches pub.dev as a dead link. Write references to the Dart
surface in **plain backticks with the Dart camelCase name**.

⚠ The gate cannot see a *wrong* name: plain backticks resolve nothing, so they
never warn. It proves every `[...]` reference points at a real symbol, not that
the prose names the right one.

`make rust-doc` is the counterpart for the Rust side — the intra-doc links in
the parts of `rust/src/` that stay in Rust, which `make doc` cannot see. It is
also a gate (`RUSTDOCFLAGS=-D warnings`), and CI runs it.

**`make rust-clippy` is host-only, and `make rust-clippy-web` is the other
half.** Not a thoroughness setting: a `cfg(target_arch = "wasm32")` body is a
different implementation of the same function, so the host pass reads none of
its lines while reporting green over the file that contains them. CI runs both.

⚠ The wasm32 leg uses `cd rust`, not `--manifest-path`. Cargo finds
`.cargo/config.toml` relative to the CWD, so invoking it from the repository
root drops the wasm32 rustflags and lints a configuration the crate never
builds under — measured as a different compile, not merely different paths in
the output.


`dartdoc_options.yaml` is `.pubignore`d on purpose — pub.dev runs dartdoc itself
and would honour the same promotion, which could break documentation generation
for an already-published version.

### Utilities
```bash
make get                          # Get dependencies
make get ARGS="--directory=example_cli"  # Resolve example_cli (its analyze needs it)
make clean                        # Clean build artifacts (including rust/target)
make version                      # Show the package and crate versions
make rust-update                  # Update Cargo.lock + regenerate notices
make third-party-notices          # Regenerate THIRD_PARTY_NOTICES.txt
make verify-third-party-notices   # Check it matches the dependency graph
make verify-frb-pins              # Check every file names the same FRB version
make verify-pub-limits            # Check no file is over what pub.dev accepts at upload
make verify-release-artifacts ARGS=<dir>  # Check release archives hold what their names say
make actionlint                   # Lint the GitHub Actions workflows
make check-new-libsignal-version  # Check for new upstream libsignal version
make check-upstream-advisories    # Check signalapp/libsignal's published advisories against Cargo.lock
make check-new-libsignal-version ARGS="--update"  # Apply update
make check-template-updates       # Check for copier template updates
make update-template ARGS="--version vX.Y.Z"  # Apply a template update (runs copier)
make update-template ARGS="--version vX.Y.Z --data key=value"  # ...answering a question it adds
make check-targets                # Check deployment targets (iOS/macOS/Android)
make check-targets ARGS="--ios --set 14.0"  # Set iOS target everywhere
make check-msrv                   # Check the minimum Rust version against the graph
make check-msrv ARGS="--update"   # Raise it everywhere it is stated
make update-evidence ARGS="--out /tmp/evidence"  # What an upstream update changed
make update-changelog ARGS="--version vX.Y.Z"  # Update CHANGELOG with AI
make help                         # Show all available commands
```

## Project Overview

Dart bindings for libsignal using Flutter Rust Bridge (FRB) - Signal Protocol implementation for end-to-end encryption.

### Key Features
- Signal Protocol (PQXDH, Double Ratchet with the post-quantum SPQR)
- Sealed Sender (anonymous messaging)
- Group Messaging (SenderKey)
- Native libraries delivered via Dart build hooks (`hook/build.dart` + `code_assets`)
- Automated security updates via GitHub Actions

### Upstream Repository
- **libsignal**: https://github.com/signalapp/libsignal

### Security
See [SECURITY.md](SECURITY.md) for security guidelines and code review checklist.

## Project Structure

```
libsignal/
├── lib/                            # Dart library code
│   ├── libsignal.dart              # Public API: the only file consumers import
│   └── src/
│       ├── rust/                   # Auto-generated FRB bindings
│       ├── protocol/               # SessionBuilder, SessionCipher
│       ├── groups/                 # GroupCipher (sender keys)
│       ├── sealed_sender/          # SealedSenderCipher
│       ├── stores/                 # Store interfaces and in-memory implementations
│       ├── security/               # SecureBytes, zeroize()
│       ├── platform/               # Finding and loading the library or WASM module
│       └── libsignal.dart          # Main library initialization
├── rust/                           # Rust source code for FRB
│   ├── Cargo.toml                  # Rust dependencies (libsignal version here)
│   ├── build.rs                    # Linker flag for the Apple libraries
│   ├── src/
│   │   ├── api/                    # Public FRB API (Dart-callable functions)
│   │   └── lib.rs                  # Library root
│   └── fuzz/                       # cargo-fuzz targets
├── hook/                           # Dart build hook (hooks/code_assets)
│   └── build.dart                  # Downloads precompiled native libraries
├── wasm/                           # The released WASM module, committed
├── web_module.json                 # Which release wasm/ holds
├── scripts/                        # Development scripts (use via Makefile!)
├── test/                           # Tests
├── example/                        # Example app and the integration tests
├── example_cli/                    # Command-line example, durable stores included
├── Makefile                        # Entry point for all commands
├── pubspec.yaml                    # Package config
├── flutter_rust_bridge.yaml        # FRB codegen configuration
└── .github/workflows/              # CI/CD workflows
```

## Build System

This is a **plain Dart FFI package** — no `flutter: plugin:` section and no
platform scaffolding (`ios/`, `macos/`, `android/`, `linux/`, `windows/` dirs
do not exist). Native libraries are delivered via Dart **build hooks**
(`hook/build.dart`, using the `hooks`/`code_assets` packages).

### How It Works

1. **End users**: `hook/build.dart` downloads the precompiled binary for the
   target platform from the GitHub Release `libsignal_frb-<version>` (no Rust
   needed) and registers it as a code asset
2. **Developers**: build from source via `make build` (or `make build-web`); the
   hook then picks up the host-matching `rust/target/release/` build
   automatically, provided `make build` stamped it with the current crate
   version (no marker needed). Cross-target builds (`make build-android`,
   `make build-ios`, `make build ARGS="--target <triple>"`) land in
   `rust/target/<triple>/release/` and are picked up the same way, for that
   target only — the host's own triple excepted, which reads
   `rust/target/release/` alone. `.skip_libsignal_hook` is only an
   internal escape the Makefile uses while wrapping pub-get/codegen/doc — when
   present the hook returns immediately and registers **no** asset
3. **CI**: `build-libsignal.yml` builds and uploads binaries when a
   `libsignal_frb-<version>` tag is pushed (stage 1 of the release flow)

### Precompiled Binaries

- Uploaded to a GitHub Release tagged `libsignal_frb-<version>` (must equal the
  `rust/Cargo.toml` crate version)
- SHA256 checksums are resolved before download; the hook fails closed if a
  trusted checksum cannot be obtained

### Deployment Targets

Source of truth is `.copier-answers.yml` (`ios_min_version`,
`macos_min_version`, `android_min_sdk`). `make check-targets` verifies (or with
`--update`/`--set` fixes) every copy: the CI build env vars
(`IPHONEOS_DEPLOYMENT_TARGET`, `MACOSX_DEPLOYMENT_TARGET`, cargo-ndk
`--platform`), the example Xcode projects, which may name a newer target (they do,
15.0 and 12.0, the oldest Xcode 27 builds), and the README platform table.
`make build-android` reads the minSdk from it via
`scripts/get_android_min_sdk.dart`.

### Build Requirements (for source builds)

- **Rust toolchain** (rustup, cargo)
- **protoc** (Protocol Buffers compiler, required by libsignal-protocol and spqr):
  `make setup-protoc`
- **Android NDK** and **cargo-ndk** (for Android builds): `make setup-android`
  installs the second
- **Xcode** (for iOS/macOS builds)
- **wasm-pack** (for Web/WASM builds): `make setup-web` installs the pinned version

### libsignal Version

The libsignal version is specified in `rust/Cargo.toml`:

```toml
[dependencies]
libsignal-protocol = { git = "https://github.com/signalapp/libsignal", tag = "v0.110.0" }
```

To check/update the version:
```bash
make check-new-libsignal-version              # Check for updates
make check-new-libsignal-version ARGS="--update"  # Update rust/Cargo.toml
make rust-update                              # Update Cargo.lock
make codegen                                  # Regenerate FRB bindings
make build                                    # Or the tests run the previous libsignal
make test
make update-changelog ARGS="--version vX.Y.Z" # Update CHANGELOG with AI (requires AI_MODELS and a key)
```

> This updates the **libsignal dependency** only. It does **not** bump the
> `libsignal_frb` crate version — that happens at release time via
> `make release-frb` (see [Release Flow](#release-flow-two-stages)).

### AI-Powered Changelog

`make update-changelog` (and the CHANGELOG entry `make update-template` writes)
hand the release notes to an AI model. **Which** model is configuration, not
code: `AI_MODELS` holds an ordered, comma-separated list of `provider/model`
entries and the first one that has a key and answers wins.

**There is no default list.** With `AI_MODELS` unset nothing is called and the
entry is simply not written — a model that writes into this repository's
CHANGELOG is one somebody named, not one the template picked. Keys without a
list is a misconfiguration rather than an opt-out, so that case warns loudly
instead of going quiet.

```bash
AI_MODELS=anthropic/claude-opus-5 ANTHROPIC_API_KEY=xxx \
  make update-changelog ARGS="--version v1.0.0"

# Pick a different model, or a different order, without touching the code
AI_MODELS=google/gemini-3.5-flash-lite ANTHROPIC_API_KEY=… GEMINI_API_KEY=… \
  make update-changelog ARGS="--version v1.0.0"
```

| Variable | Purpose |
|----------|---------|
| `AI_MODELS` | Ordered `provider/model` list, highest priority first. **Required** — there is no default; unset means no model is called. |
| `ANTHROPIC_API_KEY` | Key for `anthropic/…` entries ([console](https://console.anthropic.com/settings/keys)). |
| `GEMINI_API_KEY` | Key for `google/…` entries ([AI Studio](https://aistudio.google.com/apikey)). |
| `OPENROUTER_API_KEY` | Key for `openrouter/…` entries ([keys](https://openrouter.ai/keys)). |
| `AI_EFFORT` | How hard the model is asked to think: `low`, `medium` (default), `high`, `xhigh`, `max`. Ignored by providers that have no such knob. |

An entry whose key is unset is skipped silently — that is how the list says
"use this if it is available". A malformed entry or an unknown provider is
warned about loudly, because it is a typo, not a choice.

Keys are read from the environment and go out in one request header each
(`x-api-key`, `x-goog-api-key`, `Authorization`). They are never put in a URL,
in process arguments, or in the prompt, and nothing logs them — the priority
line prints model ids and variable *names* only. Provider error bodies are
quoted into logs and pull-request output, so the key is stripped from those
before they are reported.

`openrouter` is an aggregator, so its model half is itself a `vendor/model`
pair — an entry reads `openrouter/anthropic/claude-opus-5`. It buys one key for
many models (swapping model costs neither code nor a new secret), at the price
of a third party on the path and a weaker schema guarantee: structured-output
support is per model **and** per backing provider, and `strict` is enforced
exactly by some and treated as guidance by others. A model that cannot do
structured outputs is rejected outright rather than silently downgraded.

The next entry is tried only when a model produced **no** answer: a network
failure, an auth/rate-limit/server status, a refusal, or a response cut off at
the token limit. Never on the *content* of an answer — switching providers
because an entry read poorly would make the CHANGELOG silently inconsistent.

In CI these are step-scoped: `AI_MODELS` as a repository/organization
**variable**, the keys as **secrets**. The pull request body names the model
that wrote the entry.

If no model answers, nothing is guessed: the entry is left unwritten, the run
says why, and the pull request is labelled `changelog-needed`.

The same run decides whether the update could be merged unread — `mergeEligibilityFrom`
in `scripts/src/update_changelog.dart` — and the pull request says so under
*Merge without review?*. It is a report: nothing merges on it yet. The rule is
strict on purpose: in the crates this package builds only quoted version
strings may move, so a protocol constant never passes.

### What the entry is judged against

`.github/agent-prompts/changelog-scope.md` holds this project's own statement of
what it binds and exposes, and the prompt classifies every upstream change
against it: anything that cannot be tied to something named there is invisible
to this package's users and must not be presented as a feature of it. The
template writes that file once and never overwrites it, so keeping it current is
this project's job — a stale list is how somebody else's release notes end up
described as our features.

**The model reads the `spqr` range, and a person checks what it wrote.** The
sparse post-quantum ratchet runs inside the exposed Double Ratchet but is its
own repository, so the libsignal compare shows a bump only as a version number
in a manifest. The update therefore fetches `spqr`'s own range — commits, files
and patches — and gives it to the model in a section of its own, and the scope
file asks it to describe what those patches show. When that fetch fails, the
section is missing and the scope file asks for no claim about what changed
inside. The model is still sent a plain completion with no tools, so nothing in
the scope file may ask it to fetch anything. A moved `spqr` keeps the update
from being eligible to merge unread, so the entry is read against the range: it
is `other-git-deps/spqr.md` in the `update-evidence` artifact the update
workflow attaches to its run (the pull request links it, and its README names a
range that could not be fetched), and `make update-evidence ARGS="--out <dir>"`
writes the same locally. The build repair's agent gets it in
`.agent-scratch/evidence/`, and so does the review's, whose comment names the
files it opened.

**Of a crate from crates.io the model reads what it says of itself.** For each one
that moved and is compiled into the library, that is the changelog the crate
packs, from the version before to the new one. The entry may take an item from it
only where a caller's data or secrets are treated differently or a crash is gone,
and as the crate's own statement. Nobody has read the source then: for a crate
that does cryptography (`libcrux-*`, `curve25519-dalek`) that is the person's part.
The evidence names every such crate that packs no changelog.

⚠ **Then diff the encoder, not just the file list.** On 1.5.3 → 1.6.0 the
serializer moved in the diff and was byte-identical all the same — the parsing
was regrouped so a message from an unsupported version could still be read. A
changed `serialize.rs` is not a changed wire format; compare the function at
both tags before writing either claim.

## Development Workflow

### 1. Implement Rust API

Add your Rust functions in `rust/src/api/`:

```rust
// rust/src/api/greeting.rs
pub fn greet(name: String) -> String {
    format!("Hello, {}!", name)
}
```

Register the module in `rust/src/api/mod.rs`:

```rust
pub mod greeting;
```

### 2. Generate Dart Bindings

```bash
make codegen
```

This generates Dart code in `lib/src/rust/`.

### 3. Build Native Library

```bash
# For current platform
make build

# For specific target
make build ARGS="--target aarch64-apple-darwin"
```

### 4. Run Tests

```bash
make test
```

### 5. Check it in a real app

```bash
make test-example ARGS="-d macos"   # needs `make build` first
```

A new function in `rust/src/api/` also needs a test in
`example/integration_test/capabilities/`; `make coverage-example` fails without it.

## Release Flow (two stages)

Releasing is **two independent stages**, each with its own command and tag. The
`libsignal_frb` native crate (`rust/Cargo.toml` version) and the `libsignal` Dart
package (`pubspec.yaml` version) are versioned and released separately.

```
libsignal dep-update PRs  ──►  merge to main  ──►  (accumulate, no binary)
                                                        │
   Stage 1: native crate ── make release-frb ARGS="--version X.Y.Z"
     bumps rust/Cargo.toml, stamps CHANGELOG frb Highlight, signs commit +
     tag `libsignal_frb-X.Y.Z`, pushes  ──►  build-libsignal.yml builds &
     publishes the native binaries (GitHub Release `libsignal_frb-X.Y.Z`)
                                                        │
   Stage 2: Dart package ── make release ARGS="--version X.Y.Z"
     verifies the stage-1 binary exists and passed the integration tests,
     dry-runs, bumps pubspec, finalizes CHANGELOG, installs that crate's web
     module, signs commit + tag `vX.Y.Z`, pushes  ──►  publish.yml → pub.dev
     (the build hook downloads the stage-1 binary, which already exists)
```

**Key rules:**

- **Automated libsignal update PRs do NOT bump the `libsignal_frb` crate version
  and do NOT build binaries.** They only update the dependency + CHANGELOG.
  Dependency updates accumulate on `main` (CI still builds from source and tests
  them); no throwaway native binary is produced.
- **The native build is triggered by pushing a `libsignal_frb-<version>` tag**
  (created by `make release-frb`), not by pushing to `main`. The tag must equal
  the `rust/Cargo.toml` crate version (the workflow validates this).
- **Stage 1 must finish before stage 2** — the published Dart package's build
  hook downloads the precompiled `libsignal_frb-<crate>` binary, so it must
  already exist before you tag the pub.dev release.
- Skills: [`release-frb-crate`] (stage 1) and [`release-package`] (stage 2).

### Stage 1 — release the native crate

```bash
# From a clean, up-to-date main. You enter your signing passphrase during the
# command (commit + tag are signed; the terminal is inherited).
make release-frb ARGS="--version X.Y.Z"      # bump + commit + tag + push
make release-frb ARGS="--version X.Y.Z --no-push"   # local only
```

Before its question the command lists the direct dependencies and the C code that
moved since the last release, and says when the newest Rust has not been through
`Tests`.

Choose `X.Y.Z` by SemVer of the FFI surface (see the `release-frb-crate` skill):
a non-empty `lib/src/rust/` codegen diff since the last frb release means the
wire signature moved (≥ minor; major if breaking).

### Stage 2 — release the Dart package

```bash
# After the stage-1 native build has finished. Same interactive signing flow.
make release ARGS="--version X.Y.Z"                # verify frb binary + dry-run +
                                                   # bump + finalize CHANGELOG +
                                                   # fetch the web module +
                                                   # pub.dev size limits +
                                                   # signed commit/tag/push
make release ARGS="--version X.Y.Z --no-push"      # local only
```

`make release` refuses to proceed until the stage-1 GitHub Release
`libsignal_frb-<rust/Cargo.toml version>` exists (the published build hook
downloads it) **and was built from this tree** — a release left by an earlier cut
carries the same version string with different bindings, and neither runtime
check catches that. "Built from this tree" is checked on the binary's sources:
`rust/` (all but `rust/fuzz` and `rust/deny.toml`) and `lib/src/rust/` at the
stage-1 tag must equal `HEAD`'s, compared by git object: the tag's through
GitHub's contents API, `HEAD`'s with `git ls-tree`, so `HEAD` need not be
pushed.
So **any** commit touching them after stage 1 needs a new crate, a test-only
change under `rust/src` and a docstring-only regeneration included: the check
cannot tell those apart and refuses them all. `--skip-frb-check` skips both
checks; pass it only if you verified the binary by hand.

Then it refuses until the integration tests have passed on that binary. It
accepts two kinds of run:

- **The run `integration.yml` starts after the native build.** It is found by its
  title, `Released binaries of libsignal_frb-<crate>`, because GitHub records
  `main`'s head as the commit of a `workflow_run`, not the tag's. Its `resolve`
  job tests only when a tag of that name is at the commit the build ran on. The
  build runs by hand on any ref and checks the crate version only for a tag, so a
  branch named like one gets the title and no test job, which counts as no run.
- **A run started by hand on the released binaries at `HEAD`**
  (`gh workflow run integration.yml -f library=release`). This is the way through
  for a crate built before the workflow existed.

A newer run decides over an older one, and while a run is still going it refuses:
start it again once the run has finished. A run
that tested nothing does not count. `--skip-integration-check` skips this check
(`scripts/src/release_integration.dart`).

After the checks it runs `make publish-dry-run` (on the clean, pre-bump tree),
bumps `pubspec.yaml`, then
finalizes the CHANGELOG (renames `[Unreleased]` → `[X.Y.Z] - <today>` in place —
no empty `[Unreleased]` is left behind — and rewrites the bottom `[Unreleased]:`
compare link to `vX.Y.Z...HEAD`), installs the web module of the stage-1 release
(`make fetch-web`), then measures the result against pub.dev's
upload limits (`make verify-pub-limits` — the dry-run does not check them, and
pub.dev refuses an oversized file only at upload, after the tag), then signs a
commit + tag `vX.Y.Z` and pushes — `publish.yml` publishes to pub.dev. Choose `X.Y.Z` by SemVer of the **public Dart
API** (independent of the crate version).

**Between the stages, `Integration Tests` runs on the released binary, and
`make release` refuses until it has passed.** `integration.yml` starts by itself when the native
build of a `libsignal_frb-*` tag succeeds. It runs the package in a real app on
every platform, through the hook's download path, checksums included (on the
web, the released module, attestation included).
`make release` refuses to tag until that run has passed. `publish.yml` runs the
same tests again before it uploads, but only after the tag, and a failure there
leaves a tag pushed with no version on pub.dev. The two can still disagree, because
commits after stage 1 can change the Dart side and the tests, and only `publish.yml`
runs those against the binary. After the upload it makes a new app that
depends on what went up, on the pinned Flutter and on the newest, so a problem a
consumer would hit shows up as that run going red. That last part cannot stop the
release; retracting is a decision.

The whole unit suite against the released binary, on this host, is still worth
running by hand for a major. `test.yml`, its `workflow_run` after the native build
included, builds from source with `make build`, so nothing else does it. Check
`HEAD` out in a fresh sibling worktree, which has no `rust/target/`, and run the
suite there without `make build`: the build hook then downloads
`libsignal_frb-<crate>` from the release and every test runs against it.

```bash
git worktree add --detach ../stage2-check HEAD
cd ../stage2-check && make get && make test   # no make build: the hook downloads
cd - && git worktree remove ../stage2-check
```

## Supported Platforms

| Platform | Architecture |
|----------|--------------|
| Linux | x86_64, arm64 |
| macOS | arm64, x86_64 |
| Windows | x86_64 |
| iOS | device, simulator |
| Android | arm64-v8a, armeabi-v7a, x86_64 |
| Web | wasm32 |

## Security Considerations

> **Important:** See [SECURITY.md](SECURITY.md) for full security policy and best practices.

### Supply Chain Security
- All native libraries are built from source in GitHub Actions
- SHA256 checksums verify downloaded libraries
- Pin to specific upstream releases
- Tools that shape or inspect the shipped binary are pinned by version, and by
  checksum where CI downloads them (`cargo-ndk`, `wasm-pack`, `actionlint`). None of
  these pins is moved by Dependabot — it does not read `cargo install` or
  `curl` lines, nor a make variable — so they move by hand. wasm-pack's is
  `WASM_PACK_VERSION` in the `Makefile`, the one place it is named: every job
  that builds for the web installs it through `make setup-web`, built from its
  own lock file
- Runner images are named by version too: every Ubuntu job runs on
  `ubuntu-26.04` (`ubuntu-26.04-arm` for arm64), every macOS job on
  `macos-26` and every Windows job on `windows-2025-vs2026`, never on a
  `-latest` label, which GitHub moves to a new image without a commit. The
  next image is a change of its own, to every job on that system at once, and
  for Linux the release build is the one to measure first: its image sets the
  oldest glibc a consumer needs
  (`build-libsignal.yml`)
- signalapp/libsignal's own security advisories are read daily
  (`make check-upstream-advisories`, a job of `check-libsignal-updates.yml`)
  and held against the crates `rust/Cargo.lock` resolves. `make rust-audit`
  reads RustSec, and Dependabot's alerts, which `make setup-repo-protections`
  turns on, read GitHub's global database; an advisory
  an upstream publishes only in its own repository reaches neither until
  someone files it there. A covered version, a range the check cannot read and
  a fetch that failed all turn the run red; drafts are never asked for

### Code Review Checklist
1. No hardcoded keys or secrets
2. Memory properly freed after use
3. Sensitive data zeroed before freeing
4. No timing side-channels

## FVM (Flutter Version Management)

This project uses FVM for consistent Flutter/Dart versions.

**Version:** Flutter 3.38.4, which `.fvmrc` pins and which brings its own Dart

FVM is automatically installed by `make setup`.

## Windows Users

On Windows, install `make` first:
- Chocolatey: `choco install make`
- Scoop: `scoop install make`
- Or use WSL, with `make` installed there

## Architecture

This project uses **Flutter Rust Bridge (FRB)** for Rust-Dart interoperability:

- **Rust layer** (`rust/src/api/`) wraps `libsignal-protocol` crate (pure Rust, not C FFI)
- **FRB codegen** generates Dart bindings in `lib/src/rust/`: the keys, records,
  messages and functions Dart calls directly
- **Hand-written Dart** on top of them is what works with stores: `SessionBuilder`,
  `SessionCipher`, `GroupCipher` and `SealedSenderCipher` pass the store
  interfaces of `lib/src/stores/` to the bindings as callbacks

### Regenerating FRB Bindings

When modifying Rust code in `rust/src/api/`:

```bash
make codegen
```

This runs `flutter_rust_bridge_codegen generate` using `flutter_rust_bridge.yaml` config.

## Unimplemented Functionality

Some libsignal features are not yet implemented in this library:

### zkgroup (Zero-Knowledge Groups)
- Profile keys, credentials, group calls
- Server-side verification
- Not needed for basic Signal Protocol messaging

### SVR (Secure Value Recovery)
- Server-side functionality for PIN-based backups
- Not typically needed in client applications

## Stores Architecture

Stores are **required** for Signal Protocol operations due to Double Ratchet:
- Each message changes session state (ratchet advances)
- State must be persisted for correct encryption/decryption
- Without stores, repeated operations will fail or produce incorrect results

### Minimum Required Stores

What each operation reads or writes:

| Operation | SessionStore | IdentityKeyStore | PreKeyStore | SignedPreKeyStore | KyberPreKeyStore | SenderKeyStore |
|-----------|:---:|:---:|:---:|:---:|:---:|:---:|
| Build a session from a bundle | ✓ | ✓ | - | - | - | - |
| Encrypt; decrypt on an existing session | ✓ | ✓ | - | - | - | - |
| Decrypt a pre-key message (new session) | ✓ | ✓ | ✓ | ✓ | ✓ | - |
| Group messaging | - | own key pair | - | - | - | ✓ |

**Note:** `SessionCipher` and `SealedSenderCipher` take the first five in their
constructor whatever is called on them, because a message to decrypt can be a
pre-key message.

### What Works WITHOUT Stores

- Key generation (`PrivateKey.generate()`, `IdentityKeyPair.generate()`)
- Signing and verification (`privateKey.sign()`, `identityKeyPair.sign()`,
  `publicKey.verify()`)
- Message parsing — `SignalMessage`, `PreKeySignalMessage`, `SenderKeyMessage`,
  `SenderKeyDistributionMessage`, `PlaintextContent`,
  `UnidentifiedSenderMessageContent` (construct *and* parse), and
  `sealedSenderV2ParseSentMessage`. Parsing validates structure only — it never
  authenticates; see SECURITY.md
- Certificate validation (`validateSenderCertificate()`)
- Creating `PreKeyBundle` from existing keys

### Sealed-Sender Envelope Operations (identity only, no session stores)

| Operation | Needs |
|-----------|-------|
| `sealedSenderEncryptFromUsmcWithCallbacks` | identity key pair + `getIdentity` for the recipient |
| `sealedSenderDecryptToUsmcWithCallbacks` | identity key pair + `getIdentity` for the sender + trust root (validates the sender certificate) |
| `sealedSenderMultiRecipientEncryptWithCallbacks` | identity key pair + `getIdentity` per destination + caller-supplied `SessionRecord` bytes |

None of these write to a store — they do no Double Ratchet work.

### Available Implementations

**In-memory stores** (in `lib/src/stores/in_memory/`) are for **testing only**:
- `InMemorySessionStore`
- `InMemoryIdentityKeyStore`
- `InMemoryPreKeyStore`
- `InMemorySignedPreKeyStore`
- `InMemoryKyberPreKeyStore`
- `InMemorySenderKeyStore`

For production, implement store interfaces with secure storage (SQLite, SecureStorage, etc.).

## Changelog Format

Each release is a `## [X.Y.Z] - YYYY-MM-DD` heading split into **audience-scoped**
sections. Keep this structure so entries stay consistent across releases.

```markdown
## [X.Y.Z] - YYYY-MM-DD

### For Users

#### ✨ Highlights

- **<headline>** — short description (mark breaking ones **(breaking)**)
- **libsignal vX.Y.Z** — ... (state "unchanged this release" if it didn't move)
- **libsignal_frb vX.Y.Z** — Rust FFI bindings

#### Added

- **<summary>** — new public API or capability a consumer can call

#### Changed (Breaking)

- **<summary>** — what broke. Include an **Action required:** note.

#### Changed

- **<summary>** — non-breaking behavior/API change

#### Security

- **<summary>** — security-relevant, user-observable change

#### Fixed

- **<summary>** — bug fix

#### Documentation

- **<summary>** — documentation a consumer reads (README, API docstrings, SECURITY.md)

### For Contributors

#### Added

- **<summary>** — internal tooling only (fuzzing, cargo-deny, scripts, …)

#### Changed

- **<summary>** — CI / lints / build config / template adoption
```

Rules:
- **`### For Users`** = anything a consumer of the published package can observe
  (public API, runtime behavior, the native binary, the build hook). A change is
  "For Users" even if it feels internal when a consumer sees it at build/run time
  (e.g. `overflow-checks` in the shipped binary).
- **`### For Contributors`** = changes that do NOT affect the published package's
  behavior (CI, dev tooling, lints, fuzzing, cargo-deny, build scripts, template
  adoption).
- Every bullet starts with a **bold summary** + em-dash, then the detail.
- Omit any section/subsection with no entries. Order subsections as shown
  (Highlights → Added → Changed (Breaking) → Changed → Security → Fixed →
  Documentation). The order is the list, not a subset of it: where
  `update_changelog` has to create `#### Changed`, it puts it before the first
  heading that the list does not place above it, so a subsection filed out of
  order moves where the entry lands.
- Released sections are immutable; edit the top pending version until release.

## Publishing Checklist

**Do not tag or bump versions by hand** — that bypasses the stage-1 native-binary
existence check, the CHANGELOG finalization, and the publish dry-run. Both
scripts require a clean tree and create a **signed** tag. Do not count on the
`Protect release tags` ruleset to refuse an unsigned one: only Admin may create
a tag at all, and Admin bypasses it (`always`), its `required_signatures` rule
included.
Use the two-stage flow documented above (see
[Release Flow](#release-flow-two-stages)).

**What to have green before starting stage 1** — the release scripts run some of
these, not all of them:

```bash
make analyze ARGS="--fatal-infos"
make format-check
make build                      # or the tests run the released library
make test
make rust-test                  # incl. the release-profile panic guard
make rust-check-ios             # the iOS targets; CI runs it too, not as a required check
make rust-clippy
make rust-clippy-web            # blocking: the wasm32 half, which the above cannot see
make doc                        # blocking: unresolved doc references
make rust-doc                   # blocking: intra-doc links, host + wasm32
make build-web                  # mandatory after ANY rust/** change
make test-web                   # the crate's wasm32 tests, in a real browser
make rust-audit
make rust-deny
make verify-frb-pins
make verify-third-party-notices
make actionlint                 # workflows: static + shellcheck (CI runs it too)
make restore-web                # build-web changed wasm/, and the next one refuses that
make publish-dry-run            # size limits first; then exits 65 on ANY warning, a dirty tree included
```

**Push first and let CI go green, then tag.** `make release-frb` only *warns*
when local `main` is ahead of origin, and then pushes those commits together
with the release tag — so commits CI has never seen would reach origin at the
same moment the tag starts the native build. CI does compile and execute wasm on
every push and pull request (`Build WASM` and `Rust unit tests (browser)`, Linux
x86_64 leg), which is what makes "push first" a real gate rather than a
formality; it was not always so, and that is how crates 6.1.0 and 6.1.2 burned.

```bash
# Stage 1 — native crate (bumps rust/Cargo.toml, tags libsignal_frb-X.Y.Z):
make release-frb ARGS="--version X.Y.Z"
# …wait for build-libsignal.yml to publish the native binaries…

# Stage 2 — Dart package (what it checks and does: Release Flow, above):
make release ARGS="--version X.Y.Z"
```

## Claude Skills

Claude Code skills available in this project (invoke with `/<skill>` or used automatically by Claude):

| Skill | Description |
|-------|-------------|
| `build-native` | Build the native libraries for a given platform |
| `frb-patterns` | Flutter Rust Bridge patterns and conventions for this project |
| `release-frb-crate` | Release a new `libsignal_frb` native crate (stage 1) |
| `release-package` | Prepare a new version for publication to pub.dev (stage 2) |
| `security-review` | Review Dart code that uses this package for security mistakes |
| `stores-implementation` | Implement the store interfaces on durable storage |
| `update-libsignal` | Update the upstream libsignal version |
| `update-template` | Update copier template to latest version |
