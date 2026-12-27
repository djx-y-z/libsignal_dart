import 'dart:convert';
import 'dart:io';

import 'package:libsignal/src/platform/platform_io.dart';
import 'package:test/test.dart';

/// The literal directory name flutter_tools installs code assets under, spelled
/// out per host rather than derived from `Platform.operatingSystem` — that is
/// the implementation's own expression, and reusing it would make the test pass
/// even if the token were wrong.
String hostAssetDir() {
  if (Platform.isMacOS) return 'macos';
  if (Platform.isLinux) return 'linux';
  if (Platform.isWindows) return 'windows';
  throw UnsupportedError('unexpected test host: ${Platform.operatingSystem}');
}

/// Through a constant, so that no line's length depends on the crate name and
/// `dart format` lays this file out the same in every project.
const _library = 'liblibsignal_frb.so';

void main() {
  group('nativeAssetSearchPaths', () {
    test('probes the directory `flutter test` installs the library into', () {
      expect(
        nativeAssetSearchPaths(_library),
        contains('build/native_assets/${hostAssetDir()}/$_library'),
        reason:
            '`flutter test` installs the registered CodeAsset under '
            'build/native_assets/<os>/ and never creates .dart_tool/lib/. '
            'The asset id is not a path so it cannot be dlopen()ed, and on '
            "macOS and Linux nothing on flutter_tester's search path covers "
            'that directory - so dropping this entry makes init() fail in the '
            'unit tests of every Flutter package that depends on us.',
      );
    });

    test('probes the bundled locations before the working-directory one', () {
      final paths = nativeAssetSearchPaths('libx.so');

      expect(
        paths.first,
        '.dart_tool/lib/libx.so',
        reason:
            '`dart run`/`dart test` is the hot path and the only location the '
            'SDK itself provisions.',
      );
      expect(
        paths.where((p) => p.endsWith('/../lib/libx.so')),
        isNotEmpty,
        reason:
            'AOT bundles (`dart build cli`) put the library in lib/ next to '
            'the executable.',
      );
      expect(
        paths.last,
        'build/native_assets/${hostAssetDir()}/libx.so',
        reason:
            'This entry is relative to the working directory, so it must stay '
            'behind the AOT bundle.',
      );
    });

    test('a shipped program looks only next to its executable', () async {
      final paths = nativeAssetSearchPaths(_library, shipped: true);

      expect(
        paths.single,
        endsWith('/../lib/$_library'),
        reason:
            'A compiled application can be started from any directory. One '
            'that looked there would run the code of whoever can write to it, '
            'instead of the library it shipped with.',
      );
      expect(
        File(paths.single).isAbsolute,
        isTrue,
        reason: 'A relative path is one under the working directory.',
      );

      // And a shipped program is recognized as one: the flag is a constant of
      // the compiler, so it takes a program compiled with it to see that the
      // search follows it. The bare VM (`--disable-dart-dev`) runs no hooks.
      final script = File.fromUri(
        Directory.current.uri.resolve(
          'test/platform/shipped_search_paths.dart',
        ),
      );
      for (final shipped in [true, false]) {
        final run = await Process.run(Platform.resolvedExecutable, [
          '--disable-dart-dev',
          if (shipped) '-Ddart.vm.product=true',
          script.path,
          _library,
        ]);
        expect(run.exitCode, 0, reason: '${run.stderr}');
        expect(
          const LineSplitter().convert(run.stdout as String),
          hasLength(shipped ? 1 : 3),
          reason: 'with dart.vm.product ${shipped ? 'set' : 'unset'}',
        );
      }
    });
  });
}
