import 'dart:js_interop';

@JS('BroadcastChannel')
extension type _Channel._(JSObject _) implements JSObject {
  external _Channel(String name);
  external set onmessage(JSFunction handler);
  external void postMessage(JSAny? message);
  external void close();
}

/// How many of the calls that Rust makes to Dart during [body] another tab would get,
/// if both had the names that flutter_rust_bridge gives its channels, from 0 in each.
Future<int> callsHeardByOtherTabs(Future<void> Function() body) async {
  var heard = 0;
  final names = [for (var i = 0; i < 4; i++) '__frb_lazy_port_$i'];
  final channels = [
    for (final name in names)
      _Channel(name)..onmessage = ((JSAny? _) => heard++).toJS,
  ];
  await body();
  // One message of our own to each: once they are here, all before them are too.
  final own = [for (final name in names) _Channel(name)..postMessage(null)];
  final end = DateTime.now().add(const Duration(seconds: 10));
  while (heard < own.length && DateTime.now().isBefore(end)) {
    await Future<void>.delayed(const Duration(milliseconds: 10));
  }
  for (final channel in [...channels, ...own]) {
    channel.close();
  }
  return heard - own.length;
}
