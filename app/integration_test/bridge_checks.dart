import 'package:flutter_rust_bridge/flutter_rust_bridge.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:love_app/main.dart' as app;
import 'package:love_app/src/rust/api/core.dart';

/// Start the shell and exercise the real Rust library outside fake async time.
Future<String> checkBridge() async {
  await app.main();
  final info = await coreInfo();
  expect(info.compatible, isTrue);
  expect(info.abiVersion, 1);

  await expectLater(
    startupEvents(expectedAbi: 1),
    emitsInOrder([StartupEvent.loaded, StartupEvent.abiVerified, emitsDone]),
  );

  await expectLater(
    startupEvents(expectedAbi: 2),
    emitsInOrder([
      StartupEvent.loaded,
      emitsError(
        isA<AnyhowException>().having(
          (error) => error.message,
          'message',
          'Incompatible Love core ABI',
        ),
      ),
      emitsDone,
    ]),
  );

  // first cancels the subscription. A fresh probe must still complete.
  expect(await startupEvents(expectedAbi: 1).first, StartupEvent.loaded);
  expect(await startupEvents(expectedAbi: 1).last, StartupEvent.abiVerified);
  return info.version;
}
