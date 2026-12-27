// Prints where `LibSignal.init` looks for the library named by the argument, one
// path a line. native_asset_search_paths_test.dart runs it, once compiled as a
// program that is shipped and once not.
import 'package:libsignal/src/platform/platform_io.dart';

// ignore: avoid_print
void main(List<String> args) =>
    nativeAssetSearchPaths(args.single).forEach(print);
