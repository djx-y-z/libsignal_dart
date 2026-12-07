// The scenarios `isolate_count_test.dart` runs, each in a child process of its
// own and never inside the test runner: they drive this library's Rust-to-Dart
// post function to flutter_rust_bridge's no-op on purpose, and that function
// is process-wide. Inside the runner it would cut off the async calls of every
// other suite, which is how the flake this guards against looked in the first
// place.
//
//   dart --disable-dart-dev test/platform/isolate_count_scenarios.dart \
//       <second-library|retried-init|init-race|counts-held|
//        counts-held-after-worker>
//
// The bare VM, not `dart run`, which would copy the hooked library over the
// one the test runner has loaded (the test says more). The library is the one
// a `dart test` or `dart run` of this package left in .dart_tool/lib/.
//
// It prints one line `verdict: OK ...`, `verdict: HANG ...`,
// `verdict: SKIP ...` or `verdict: COUNTS <n>`, which the test reads.
import 'dart:async';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
// ignore: implementation_imports
import 'package:flutter_rust_bridge/src/generalized_frb_rust_binding/generalized_frb_rust_binding.dart';
import 'package:libsignal/libsignal.dart';
import 'package:libsignal/src/platform/platform_io.dart'
    show countIsolateInLibrary, getLibraryName, nativeAssetSearchPaths;

/// Whether an async call is answered. An isolate this library no longer
/// counts, once the last counted one has shut down, posts every answer to a
/// no-op, so the call never completes; sync calls, which post nothing, would
/// not notice.
Future<bool> answers() async {
  try {
    await sealedSenderV2ParseSentMessage(
      data: const [],
    ).timeout(const Duration(seconds: 3));
    return true;
  } on TimeoutException {
    return false;
  } on LibSignalException {
    return true; // the answer arrived: an empty message does not parse
  }
}

/// The library `LibSignal.init` loads here, by the same search.
String loadedLibraryPath() => File(
  nativeAssetSearchPaths(
    getLibraryName(),
  ).firstWhere((path) => File(path).existsSync()),
).absolute.path;

/// Runs [body] in an isolate and returns its result once that isolate has shut
/// down, which is when its native finalizers run and its counts are undone.
///
/// The isolate leaves through `Isolate.exit`: flutter_rust_bridge keeps a port
/// open in every isolate it initializes, so one that merely returned would
/// never shut down.
Future<T> inIsolate<T>(Future<T> Function() body) async {
  final result = ReceivePort();
  final exited = ReceivePort();
  await Isolate.spawn(
    (SendPort reply) async => Isolate.exit(reply, await body()),
    result.sendPort,
    onExit: exited.sendPort,
  );
  final value = await result.first as T;
  await exited.first;
  // The exit notice can arrive just before the finalizers have run.
  await Future<void>.delayed(const Duration(milliseconds: 100));
  result.close();
  exited.close();
  return value;
}

/// Has the VM collect this isolate's garbage, young and old.
///
/// A native finalizer runs when its object is collected, and not only when
/// the isolate shuts down. A scenario is over long before the VM makes a
/// collection of its own, so without one a count that was not kept passed
/// for one that was. Which way it goes wrong depends on what was dropped,
/// measured on Dart 3.10.3 and 3.14.0 with a finalizer that closes a file:
///
/// - the object alone, its finalizer still held: the callback runs at the
///   collection, the count is undone while the isolate lives, and the
///   isolate is back to losing its answers ([secondLibrary] hangs);
/// - the object and its finalizer together, which is what dropping the
///   object that owns the finalizer amounts to: the callback never runs,
///   then or at shutdown, and the count is never undone ([countsHeld] finds
///   one too many).
///
/// Nothing outside the VM's own tests can ask for a collection, so this
/// allocates until two objects that nothing refers to are gone: one that dies
/// young, and one large enough to be born in old space, which only a full
/// collection frees.
Future<void> collectGarbage() async {
  const megabyte = 1 << 20;
  final young = WeakReference(Object());
  final old = WeakReference(Uint8List(megabyte));
  final deadline = DateTime.now().add(const Duration(seconds: 30));
  final garbage = <Object>[];
  while (young.target != null || old.target != null) {
    if (DateTime.now().isAfter(deadline)) {
      throw StateError('the VM collected no garbage in 30 seconds');
    }
    // Held for a moment, so that no compiler takes the allocations for dead.
    for (var i = 0; i < 16; i++) {
      garbage
        ..add(Uint8List(megabyte))
        ..add(List<int>.filled(1024, i));
    }
    garbage.clear();
    await Future<void>.delayed(Duration.zero);
  }
}

/// Another flutter_rust_bridge library is initialized first in the main
/// isolate; then a worker initializes only this one and exits.
///
/// flutter_rust_bridge counts an isolate only in the first library it
/// initializes there, so without a count of its own this library forgets the
/// main isolate, and the worker's exit takes its count to zero. Deterministic.
Future<String> secondLibrary() async {
  final ours = loadedLibraryPath();
  final extension = ours.substring(ours.lastIndexOf('.'));
  final other =
      '${Directory.systemTemp.createTempSync('frb_second_library_').path}'
      '/other_frb_library$extension';
  File(ours).copySync(other);
  // A copy under another name and path is a native image of its own, with
  // its own count — what a second FRB package's library is.
  final a = DynamicLibrary.open(
    ours,
  ).lookup<Void>('frb_create_shutdown_callback');
  final b = DynamicLibrary.open(
    other,
  ).lookup<Void>('frb_create_shutdown_callback');
  if (a.address == b.address) {
    return 'SKIP the copy of the library is not a separate native image here';
  }

  // What any other flutter_rust_bridge package's init does first: it takes
  // flutter_rust_bridge's one shutdown watcher of this isolate, for its own
  // library.
  GeneralizedFrbRustBinding(ExternalLibrary.open(other)).initShutdownWatcher();
  await LibSignal.init();
  if (!await answers()) return 'HANG before any worker ran';
  // What counts this isolate has to outlive a collection, not only be made.
  await collectGarbage();

  final workerAnswered = await inIsolate(() async {
    await LibSignal.init();
    return answers();
  });
  if (!workerAnswered) return 'HANG in the worker';
  return await answers()
      ? 'OK the main isolate is answered after the worker exited'
      : 'HANG the main isolate lost its answers when the worker exited';
}

/// An `init` that failed after it had counted the isolate is tried again
/// with another library, in an isolate where another flutter_rust_bridge
/// library was initialized first; then a worker initializes only this one and
/// exits.
///
/// The failed attempt leaves the isolate counted in the library it loaded.
/// The next one loads another native image, which keeps a count of its own,
/// and the isolate has to be counted there as well: counted once altogether,
/// it was left out of the library it went on to use, and the worker's exit
/// took that library's count to zero. Deterministic.
Future<String> retriedInit() async {
  final ours = loadedLibraryPath();
  final extension = ours.substring(ours.lastIndexOf('.'));
  final copies = Directory.systemTemp.createTempSync('frb_retried_init_').path;
  final other = '$copies/other_frb_library$extension';
  final abandoned = '$copies/abandoned_attempt$extension';
  File(ours).copySync(other);
  File(ours).copySync(abandoned);
  final images = {
    for (final path in [ours, other, abandoned])
      DynamicLibrary.open(
        path,
      ).lookup<Void>('frb_create_shutdown_callback').address,
  };
  if (images.length != 3) {
    return 'SKIP the copies of the library are not separate native images '
        'here';
  }

  GeneralizedFrbRustBinding(ExternalLibrary.open(other)).initShutdownWatcher();
  // What an `init` that failed after counting the isolate leaves behind: no
  // library initialized, and the isolate counted in the one it had loaded.
  countIsolateInLibrary(ExternalLibrary.open(abandoned));
  await LibSignal.init();
  if (!await answers()) return 'HANG before any worker ran';
  await collectGarbage();

  final workerAnswered = await inIsolate(() async {
    await LibSignal.init();
    return answers();
  });
  if (!workerAnswered) return 'HANG in the worker';
  return await answers()
      ? 'OK the main isolate is answered after the worker exited'
      : 'HANG the main isolate lost its answers when the worker exited';
}

typedef _Create =
    Pointer<NativeFunction<Void Function(Pointer<Void>)>> Function();

/// Counts an isolate in and out of the library as fast as it can, for
/// [args]`[1]` milliseconds: each time the count drops back to zero,
/// flutter_rust_bridge installs its no-op.
void _hammer(List<Object> args) {
  final library = DynamicLibrary.open(args[0] as String);
  final deadline = DateTime.now().add(Duration(milliseconds: args[1] as int));
  final create = library.lookupFunction<_Create, _Create>(
    'frb_create_shutdown_callback',
  );
  while (DateTime.now().isBefore(deadline)) {
    create().asFunction<void Function(Pointer<Void>)>()(nullptr);
  }
  Isolate.exit(args[2] as SendPort);
}

/// A fresh isolate initializes while another keeps taking the count to zero.
///
/// Counted only after the post function is installed — `RustLib.init`'s own
/// order — the fresh isolate is left with the no-op in most rounds. The main
/// isolate never initializes the library, or it would hold the count up and
/// hide exactly this. One hang in [rounds] is tolerated: a finalizer that has
/// already counted to zero and not yet written its no-op can still land last,
/// and only flutter_rust_bridge can close that.
Future<String> initRace({int rounds = 6}) async {
  final path = loadedLibraryPath();
  var hung = 0;
  for (var round = 0; round < rounds; round++) {
    final hammerDone = ReceivePort();
    await Isolate.spawn(_hammer, [path, 600, hammerDone.sendPort]);
    await Future<void>.delayed(const Duration(milliseconds: 50));
    final answered = await inIsolate(() async {
      await LibSignal.init();
      return answers();
    });
    if (!answered) hung++;
    await hammerDone.first;
    hammerDone.close();
  }
  return hung <= 1
      ? 'OK $hung of $rounds rounds hung'
      : 'HANG $hung of $rounds rounds hung';
}

/// How many counts this isolate holds in the library, after a worker has
/// initialized it, collected its garbage and exited when [afterWorker].
///
/// A worker has to leave the count where it found it. One whose count is
/// never undone leaves the library believing an isolate still uses it, so the
/// no-op is never installed again and flutter_rust_bridge's guard against
/// posting after `Dart_Cleanup` is off for the rest of the process. Nothing
/// hangs, which is why this counts instead of waiting for an answer.
///
/// The count cannot be read, so it is taken down by hand, one step at a time,
/// until the library installs the no-op and an async call is no longer
/// answered. The number itself is flutter_rust_bridge's business as much as
/// this package's; the test compares the two runs and expects no number.
Future<String> countsHeld({required bool afterWorker}) async {
  await LibSignal.init();
  if (!await answers()) return 'HANG before any worker ran';
  if (afterWorker) {
    final workerAnswered = await inIsolate(() async {
      await LibSignal.init();
      await collectGarbage();
      return answers();
    });
    if (!workerAnswered) return 'HANG in the worker';
  }

  final undo = DynamicLibrary.open(loadedLibraryPath())
      .lookupFunction<_Create, _Create>('frb_create_shutdown_callback')()
      .asFunction<void Function(Pointer<Void>)>();
  var undone = 0;
  while (await answers()) {
    if (undone == 16) return 'FAIL the count is still above zero';
    undo(nullptr);
    undone++;
  }
  // One of them undid the count that asking for the callback had added.
  return 'COUNTS ${undone - 1}';
}

Future<void> main(List<String> args) async {
  final verdict = switch (args.single) {
    'second-library' => await secondLibrary(),
    'retried-init' => await retriedInit(),
    'init-race' => await initRace(),
    'counts-held' => await countsHeld(afterWorker: false),
    'counts-held-after-worker' => await countsHeld(afterWorker: true),
    final other => 'FAIL unknown scenario $other',
  };
  stdout.writeln('verdict: $verdict');
  // flutter_rust_bridge keeps a port open, so returning would never exit.
  exit(0);
}
