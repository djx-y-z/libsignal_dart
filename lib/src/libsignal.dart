/// Main entry point for the libsignal library.
///
/// Provides initialization, version information, and high-level API access.
library;

import 'dart:async';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';

import 'platform/platform.dart' as platform;
import 'platform/rust_api.dart';
import 'rust/frb_generated.dart';

/// The ID the build hook registers the libsignal library under:
/// package:libsignal/libsignal
///
/// Nothing opens a library by its ID: see `tryLoadNativeAsset`.
const _nativeAssetId = 'package:libsignal/libsignal';

/// Main API class for libsignal.
///
/// Use [LibSignal.init] to initialize the library before using any
/// cryptographic operations.
///
/// ```dart
/// void main() async {
///   await LibSignal.init();
///   // ... use libsignal APIs
/// }
/// ```
///
/// ## Library Loading
///
/// The native library is loaded automatically based on the platform:
///
/// ### For Native Platforms (iOS, Android, macOS, Linux, Windows)
///
/// 1. **Custom path** (if provided via [libraryPath] parameter)
/// 2. **Build hook locations**, in order: `.dart_tool/lib/`
///    (`dart run`/`dart test`), `../lib/` next to the executable (AOT
///    bundle), `build/native_assets/<os>/` (`flutter test`)
/// 3. **FRB default**: flutter_rust_bridge's default loader, which looks in
///    `rust/target/release/` and then asks the system for the library by name
///
/// A program built with `dart build`, or a Flutter app in release mode, looks
/// only in its own bundle, and on Linux then where the system keeps its
/// libraries. It takes none from the directory it was started from.
///
/// ### For Web
///
/// The WASM module ships in the package as a Flutter web asset, and is loaded
/// from where Flutter serves it (`assets/packages/libsignal/wasm/`).
/// Custom library paths are not supported on web.
///
/// ### For Flutter apps
///
/// The build hook downloads the native library automatically; on the
/// web, the WASM module ships in the package as a Flutter asset.
/// No manual setup required.
///
/// ### For pure Dart CLI apps
///
/// `dart run`, `dart test` and `dart build` run the same build hook (Dart 3.10
/// or later), so there is nothing to build by hand. `dart pub get` does not run
/// it.
class LibSignal {
  // coverage:ignore-start
  LibSignal._();
  // coverage:ignore-end

  /// Track initialization per isolate (or single instance on web).
  static final Set<int> _initializedIsolates = {};

  /// Completes when flutter_rust_bridge is initialized in this isolate. Static
  /// fields are per isolate in Dart, so every isolate initializes it once.
  static final _ready = Completer<void>();

  /// The call of [init] that is setting up flutter_rust_bridge now, or null.
  static Completer<void>? _initializing;

  /// Initialize the libsignal library.
  ///
  /// This should be called once before using any libsignal operations.
  /// It's safe to call multiple times, also while another call is still running:
  /// each one then loads the library for itself, and all of them are done as soon
  /// as one has succeeded.
  ///
  /// The [libraryPath] parameter allows specifying a custom absolute path
  /// to the native library. If not provided, the library will be searched
  /// automatically. **Note:** This parameter is ignored on web.
  ///
  /// For multi-isolate applications, call this in each isolate that
  /// uses libsignal.
  static Future<void> init({String? libraryPath}) async {
    final isolateId = platform.getIsolateId();

    if (_initializedIsolates.contains(isolateId)) {
      return;
    }

    if (!_ready.isCompleted) {
      // Each call loads the library for itself. On the web that is a download,
      // which can hang or fail, and one that has succeeded is enough for all.
      await Future.any([_ready.future, _setUp(libraryPath)]);
    }

    _initializedIsolates.add(isolateId);
  }

  /// Loads the library and initializes FRB (Flutter Rust Bridge) with it, unless
  /// another call of [init] has been faster.
  static Future<void> _setUp(String? libraryPath) async {
    final library = await _loadLibrary(libraryPath);

    // One call at a time: FRB refuses to be initialized twice. A call that waits
    // is not told how the other one ended: an error does not reach another error
    // zone, and a caller there would wait for good.
    while (_initializing != null) {
      await _initializing!.future;
    }
    if (_ready.isCompleted) return;

    final running = _initializing = Completer<void>();
    try {
      // Before RustLib.init, not after: an isolate the library does not count
      // loses every async answer once the last counted isolate shuts down, and
      // RustLib.init can leave this one out. See the function.
      platform.countIsolateInLibrary(library);
      await RustLib.init(externalLibrary: library, api: rustApi(library));
      _ready.complete();
    } finally {
      _initializing = null;
      running.complete();
    }
  }

  /// Load the native library from the best available location.
  ///
  /// Loading order:
  /// 1. Custom path (if provided via [libraryPath] parameter)
  /// 2. Build hook locations (see `nativeAssetSearchPaths`)
  /// 3. FRB default (flutter_rust_bridge's default loader), or the place
  ///    `shippedLibraryPath` names in a shipped program
  ///
  /// None of them is under the working directory in a shipped program.
  static Future<ExternalLibrary> _loadLibrary(String? customPath) async {
    // coverage:ignore-start
    // On web, the WASM module this package ships as a Flutter asset; see
    // loadWebModule for why it is not flutter_rust_bridge's default loader.
    // Its global is the name the generated bindings read it by.
    if (platform.kIsWeb) {
      return platform.loadWebModule(
        RustLib.kDefaultExternalLibraryLoaderConfig.wasmBindgenName,
      );
    }
    // coverage:ignore-end

    // 1. Try custom path first (native only)
    if (customPath != null) {
      return platform.openLibraryFromPath(customPath); // coverage:ignore-line
    }

    // 2. Try build hook locations (Dart 3.10+ with build hook):
    // `dart run`/`dart test`, `flutter test`, and AOT bundles each install the
    // registered CodeAsset somewhere different.
    final nativeAssetLib = platform.tryLoadNativeAsset(_nativeAssetId);
    if (nativeAssetLib != null) {
      return nativeAssetLib;
    }

    // coverage:ignore-start
    // 3. A shipped program names the place where the system would look for a
    // bare name in the working directory too: see shippedLibraryPath.
    const config = RustLib.kDefaultExternalLibraryLoaderConfig;
    final shippedLibrary = platform.shippedLibraryPath(config.stem);
    if (shippedLibrary != null) {
      return platform.openLibraryFromPath(shippedLibrary);
    }

    // Everything else falls back to FRB's default loading. Its `ioDirectory`
    // is a build directory under the working directory, tried before the
    // library's name, so a shipped program goes without it: see
    // nativeAssetSearchPaths.
    return await loadExternalLibrary(
      ExternalLibraryLoaderConfig(
        stem: config.stem,
        ioDirectory: platform.kIsShipped ? null : config.ioDirectory,
        webPrefix: config.webPrefix,
        wasmBindgenName: config.wasmBindgenName,
      ),
    );
    // coverage:ignore-end
  }

  /// Whether the library has been initialized in the current isolate.
  static bool get isInitialized {
    final isolateId = platform.getIsolateId();
    return _initializedIsolates.contains(isolateId);
  }

  /// Ensures the library is initialized.
  ///
  /// Throws [StateError] if not initialized.
  static void ensureInitialized() {
    if (!isInitialized) {
      throw StateError(
        'LibSignal not initialized. Call await LibSignal.init() first.',
      );
    }
  }

  /// Clean up resources for the current isolate.
  ///
  /// By default, this only resets the isolate's initialization state.
  ///
  /// For CLI applications that are exiting, set [dispose] to `true` to
  /// also dispose the Flutter Rust Bridge runtime.
  ///
  /// **Note:** After `cleanup(dispose: true)`, you cannot reinitialize
  /// in the same process (FRB limitation).
  static void cleanup({bool dispose = false}) {
    final isolateId = platform.getIsolateId();
    _initializedIsolates.remove(isolateId);

    // coverage:ignore-start
    if (dispose && _initializedIsolates.isEmpty) {
      RustLib.dispose();
    }
    // coverage:ignore-end
  }
}

/// Base mixin for libsignal operations.
mixin LibSignalBase {
  /// Ensures the library is initialized.
  static void ensureInit() {
    LibSignal.ensureInitialized();
  }
}
