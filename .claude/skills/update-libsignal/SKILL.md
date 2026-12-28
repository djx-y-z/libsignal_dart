---
name: update-libsignal
description: Update libsignal native library version. Use when checking for updates, upgrading libsignal, bumping version, or updating native dependencies.
---

# Update libsignal Version

Guide for updating the libsignal native library version in this project.

## Review Automated PR (Most Common)

When the CI creates an automated PR for libsignal update, follow these steps. Its
`Integration Tests` run says whether the new upstream code works inside a real app
on every platform, built from the branch; a red leg there is the first thing to
read, and `make test-example` reproduces it (see CLAUDE.md, *The example app*).

### Step 1: Analyze Upstream Changes (IMPORTANT — go beyond release notes)

Release notes are often terse or incomplete. Always examine what actually
changed between the two tags. `vOLD` is the version being replaced (see the
PR title/diff), `vNEW` is the new one.

**1a. Release notes (starting point, not the whole story):**

```bash
gh api repos/signalapp/libsignal/releases/tags/vNEW --jq '.body'
```

**1b. Full commit list between the tags:**

```bash
gh api "repos/signalapp/libsignal/compare/vOLD...vNEW" --paginate \
  --jq '.commits[].commit.message | split("\n")[0]'
```

**1c. What changed in the crates we build, as patches.** The update workflow
attaches them to its run, and the pull request links it. For an update made by
hand, gather the same locally:

```bash
gh run download <run-id> --name update-evidence --dir /tmp/evidence
make update-evidence ARGS="--base origin/main --out /tmp/evidence"
```

- `upstream-patches.md` holds the patches of the upstream crates this package
  builds, `upstream-files.md` every file of the range.
- `other-git-deps/` holds the range of each git dependency from another
<<<<<<< before updating
  repository. `spqr` runs inside the Double Ratchet and is one of them: in
  upstream's own diff its bump is only a version number.
- `lockfile.md` lists every other crate that moved, and that is all it can say
  about a crate from crates.io. Read the changelog and the source of one that
  does cryptography (`libcrux-*`, `curve25519-dalek`): v0.110.0 brought the
  wiping of ML-KEM secrets that way, and upstream's notes do not mention it.
=======
  repository: in upstream's own diff its bump is only a version number.
- `lockfile.md` lists every other crate that moved, and `crate-changelogs.md`
  holds what those compiled into a shipped library say of themselves. For one
  that does cryptography read the source as well: a fix there reaches this
  package, and upstream's notes need not mention it.
>>>>>>> after updating

For the crates' full source, clone upstream:

```bash
git clone --filter=blob:none https://github.com/signalapp/libsignal /tmp/upstream
git -C /tmp/upstream diff vOLD..vNEW --stat -- rust/protocol rust/core rust/crypto rust/debug
```

**1d. Check the public API surface we actually bind.** List the upstream
types/functions referenced in `rust/src/api/*.rs`, then look for them in the
diff:

```bash
git -C /tmp/upstream diff vOLD..vNEW -- <crate>/src | grep -E '^[-+].*(pub fn|pub struct|pub enum|pub trait)'
```

**1e. Upstream `Cargo.toml` deltas** — MSRV bumps, new/removed features,
dependency updates with security advisories.

⚠ **An MSRV bump moves more than one file.** `rust-version` in
`rust/Cargo.toml` is what CI reads — `test-reusable.yml` greps it and feeds it
to the toolchain action — but that line is *rendered* from the `rust_version`
answer in `.copier-answers.yml`, and so is the version README.md and
CONTRIBUTING.md advertise to contributors. `make check-msrv ARGS="--update"`
raises them together, to the highest floor a crate of the resolved graph
declares, and the update workflow runs it after `make rust-update`. Raised in
the manifest alone, the next `copier update` renders the stale number straight
back over it. It reads what crates declare, so a crate that uses a feature
newer than its own floor still only shows up in the MSRV job.

Summarize findings as:
- **Breaking changes** (API removals, signature changes) → Rust wrapper must adapt
- **New features / new APIs** → candidates to expose in `rust/src/api/`
- **Security fixes** → must be called out in CHANGELOG.md
- **Internal-only changes** → one CHANGELOG line ("does not affect this library's API")

### Step 2: Check Why Codegen Failed (if applicable)

```bash
# Check if Rust code compiles
make rust-check
```

Common issues:
- **Removed traits** (e.g., `Ord` for `PublicKey`)
- **Changed function signatures**
- **Renamed types**
- **An item moved behind a cargo feature.** `E0599: no variant named X` (or
  `no method named X`) reads exactly like a removal, and upstream release notes
  tend to say "gated" rather than "removed", so the two are easy to conflate —
  the wrong diagnosis costs a wrapper rewritten to live without something that
  is still there. Check the feature table in that crate's `Cargo.toml` before
  adapting anything. Features are **not** transitive across crates: enabling
  one on the top-level crate does not enable it for a sibling crate this
  project depends on directly, so every dependency line in `rust/Cargo.toml`
  that names the gated item needs the feature of its own.

### Step 2b: Keep diagnostic features out of the shipped binary

Cargo features are additive and unified across every dependency table, so a
feature enabled anywhere — including under
`[target.'cfg(target_arch = "wasm32")'.dependencies]` — is enabled everywhere
the crate is built. There is no "for tests only", and no "native only": the
published library and the wasm module carry it too.

The features worth watching are the ones that change what error *values*
contain rather than what the API offers. One that turns errors into symbolized
backtraces needs no panic to reach a caller: the string travels the ordinary
error channel, crosses FFI, and lands in the consuming application's logs
naming internal paths and, on some platforms, absolute build paths.

When a bump adds such a feature, or moves an existing one, check the artifacts
rather than the manifest — the manifest is where the mistake looks harmless:

```bash
make build && make build-web
# 0 hits required, on the native library AND the wasm module
strings <built artifact> | grep -c '<a string the feature introduces>'
make restore-web   # put the committed module back
```

### Step 3: Fix Rust Code (if needed)

If `make rust-check` fails, fix the errors in `rust/src/api/`:
- Update code to match new libsignal API
- Add workarounds for removed functionality

### Step 4: Regenerate FRB Bindings

```bash
make codegen
```

### Step 5: Run Tests

```bash
make build    # the library the tests load
make test
```

### Step 6: Run Analysis

```bash
make analyze
```

### Step 7: Update CHANGELOG.md

Verify the AI-generated entry against YOUR findings from Step 1. The model read
the release notes, the commit subjects and the patches of the crates this package
<<<<<<< before updating
builds, cut to a size limit. A crate from crates.io reached it only as a version
number, so what changed inside one is yours to add:
=======
builds, cut to a size limit. Of a crate from crates.io that moved and ships, it read
the changelog the crate packs and none of the source, and where there is no
changelog only the version number, so what changed inside one is yours to add:
>>>>>>> after updating
- Fix incorrect descriptions
- Add breaking changes, workarounds, and security fixes you found in the diff
- Leave the `libsignal_frb` line out of Highlights: `make release-frb` stamps
  it when the crate is released

### Step 8: Leave the libsignal_frb Version Alone

The automated update does not touch `[package] version` in `rust/Cargo.toml`,
and neither should the review. The crate version is chosen when the crate is
released — `make release-frb ARGS="--version X.Y.Z"`, by SemVer of the FFI
surface across everything merged since the last `libsignal_frb-*` tag — so
an update that lands now is versioned together with whatever lands after it.
What this review contributes to that choice is the codegen diff (see *Binding
Regeneration* below), and, if adapting to upstream forced a breaking change in
`rust/src/api/`, a CHANGELOG entry that says so.

### Step 9: Sync Cargo.lock and the notices

```bash
make rust-update
```

It also regenerates `THIRD_PARTY_NOTICES.txt`, which CI compares with the
dependency graph.

### Step 9b: Re-validate the advisory ignores

An ignore in `rust/deny.toml`, or in `.cargo/audit.toml` when there is one, was
justified against the dependency graph as it stood when it was added. A bump
moves that graph: an advisory can become unreachable, or a new one can arrive in
the same crate an old entry silently covers. With no ignore in either, there is
nothing to do here.

Empty both lists, run `make rust-audit` and `make rust-deny`, and re-add only
what fires again — each with a reason written for the graph as it is now. An
entry that matches nothing is reported by cargo-deny as `advisory-not-detected`
and should be deleted rather than kept in case the crate comes back; the two
files are not interchangeable either, since cargo-deny also reports
*unmaintained* advisories that `cargo audit` does not fail on.

### Step 10: Commit Changes

```bash
git add rust/Cargo.toml rust/Cargo.lock rust/src/ lib/src/rust/ \
  THIRD_PARTY_NOTICES.txt CHANGELOG.md
git commit -m "fix: adapt for libsignal vX.Y.Z breaking changes"
```

### Checklist Summary

- [ ] Read release notes AND the actual commit list / diff between the tags
- [ ] Check the diff against the API surface bound in `rust/src/api/`
- [ ] Fix Rust compilation errors (if any)
- [ ] `make codegen` — regenerate FRB bindings
- [ ] `make test` — all tests pass
- [ ] `make analyze` — no issues
- [ ] CHANGELOG.md — accurate and complete (breaking changes, security fixes)
- [ ] `rust/Cargo.toml` — `[package] version` untouched (`make release-frb` moves it)
- [ ] An `E0599` was checked against the upstream feature table before being
      treated as a removal
- [ ] No diagnostic/test-only upstream feature ships — checked with `strings`
      on the built artifacts, not by reading the manifest
- [ ] Advisory ignores emptied and re-added from what still fires
- [ ] MSRV: `make check-msrv` passes (`--update` raises every copy together)
- [ ] `make rust-update` — sync Cargo.lock and `THIRD_PARTY_NOTICES.txt`
- [ ] Commit all changes

---

## Quick Update (Automatic)

```bash
# Check for updates
make check-new-libsignal-version

# Check and apply updates automatically
make check-new-libsignal-version ARGS="--update"
```

This will:
1. Check GitHub for latest libsignal release
2. Update `rust/Cargo.toml` with new libsignal dependency tags
3. Show next steps for completing the update

## Manual Update Process

### Step 1: Check Current Version

Check `rust/Cargo.toml`:
```toml
[dependencies]
libsignal-protocol = { git = "https://github.com/signalapp/libsignal", tag = "vX.Y.Z" }
```

### Step 2: Update Version

```bash
make check-new-libsignal-version ARGS="--update --version vX.Y.Z"
```

It moves the tag of both crates (`libsignal-protocol`, `libsignal-core`) and every
other place that names the version. Moved by hand in `rust/Cargo.toml` alone, the
tag is put back by the next `copier update`.

### Step 3: Update Cargo.lock

```bash
make rust-update
```

### Step 4: Regenerate FRB Bindings (if API changed)

```bash
make codegen
```

### Step 5: Run Tests

```bash
make build    # the library the tests load
make test
```

### Step 6: Commit Changes

```bash
git add rust/Cargo.toml rust/Cargo.lock rust/src/ lib/src/rust/ \
  THIRD_PARTY_NOTICES.txt .copier-answers.yml README.md CLAUDE.md CHANGELOG.md
git commit -m "chore(deps): update libsignal to vX.Y.Z"
git push
```

## Check Options

```bash
# Just check (no changes)
make check-new-libsignal-version

# Check and update
make check-new-libsignal-version ARGS="--update"

# Update to specific version
make check-new-libsignal-version ARGS="--update --version vX.Y.Z"

# Force update even if versions match
make check-new-libsignal-version ARGS="--update --force"

# JSON output for CI
make check-new-libsignal-version ARGS="--json"
```

## Version Locations

Files automatically updated by `make check-new-libsignal-version ARGS="--update"`:

| File | What | Description |
|------|------|-------------|
| `rust/Cargo.toml` | upstream tags | Native library dependency version |
| `.copier-answers.yml` | `upstream_version` | What the next `copier update` renders |
| `README.md` | Badge | Version badge in header |
| `CLAUDE.md` | Example | Code example in documentation |

Not touched: `[package] version` in `rust/Cargo.toml`. The `libsignal_frb`
version moves with `make release-frb`, not with an upstream update.

Files that need manual update:

| File | What | Description |
|------|------|-------------|
| `rust/Cargo.lock` | Dependencies | Run `make rust-update` after changing Cargo.toml |
| `CHANGELOG.md` | Entry | AI-generated in CI; verify against the upstream diff |

## Breaking Changes to Watch For

**Step 2 and Step 2b above are the list.** What a compiler can tell you —
removed traits, changed signatures, renamed types, an item moved behind a cargo
feature — is there, together with what to check before concluding that
something was removed. Step 2b covers the kind that compiles cleanly and still
reaches a consumer: a feature that changes what error *values* carry.

What neither step can see, because nothing in this repository fails when it
changes, is the upstream's own semantics:

- a protocol version the upstream now speaks, or stops speaking
- a cryptographic algorithm added, deprecated or given a new code point
- a default that moved while its signature did not

Those are read out of the upstream release notes, not out of a build, and they
belong in the changelog entry whether or not this package's API moved.

### Binding Regeneration

After updating, run:
```bash
make codegen
```

An empty diff under `lib/src/rust/` is itself the answer: the FFI surface did
not move, which is what decides whether the next release is a minor. A
non-empty one has to be read — `codegen-guard` refuses bindings that do not
match `rust/src/api/`, so committing what it generates is not optional.

## Troubleshooting

### "No updates available"
- You're already on the latest version
- Check https://github.com/signalapp/libsignal/releases

### "Cargo build failed"
- New libsignal version may have breaking API changes
- Check libsignal release notes
- May need to update Rust wrapper code in `rust/src/api/`

### Tests fail after update
- API may have changed
- Protocol version may have changed
- Review libsignal changelog for breaking changes

## Upstream Resources

- [libsignal Releases](https://github.com/signalapp/libsignal/releases)
- [libsignal Repository](https://github.com/signalapp/libsignal)
- [Signal Protocol Specification](https://signal.org/docs/)
