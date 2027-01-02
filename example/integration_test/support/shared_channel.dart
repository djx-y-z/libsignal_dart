// What the other tabs of the site hear of the calls that Rust makes to Dart. There is
// nothing of the kind natively, where a capability does not ask.
export 'shared_channel_web.dart' if (dart.library.io) 'shared_channel_io.dart';
