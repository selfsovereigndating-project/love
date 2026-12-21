import 'package:flutter_test/flutter_test.dart';
import 'package:love_app/src/rust/api/core.dart';
import 'package:love_app/src/startup.dart';

void main() {
  const ok = CoreInfo(version: '0.0.0', abiVersion: 1, compatible: true);
  const failed = CoreInfo(version: '0.0.0', abiVersion: 1, compatible: false);

  test('sends the app\'s own expected ABI', () async {
    int? sent;
    await verifyStartup(ok, (abi) {
      sent = abi;
      return Stream.fromIterable(StartupEvent.values);
    });
    expect(sent, expectedAbiVersion);
  });

  test('keeps a verified core', () async {
    final info = await verifyStartup(
      ok,
      (_) => Stream.fromIterable(StartupEvent.values),
    );
    expect(info, ok);
  });

  test('marks the core incompatible when the stream fails', () async {
    final info = await verifyStartup(
      ok,
      (_) => Stream.error('Incompatible Love core ABI'),
    );
    expect(info, failed);
  });

  test('marks the core incompatible when the stream closes early', () async {
    final info = await verifyStartup(
      ok,
      (_) => Stream.value(StartupEvent.loaded),
    );
    expect(info, failed);
  });

  test(
    'skips the stream for a core already known to be incompatible',
    () async {
      var called = false;
      final info = await verifyStartup(failed, (_) {
        called = true;
        return const Stream.empty();
      });
      expect(info, failed);
      expect(called, isFalse);
    },
  );
}
