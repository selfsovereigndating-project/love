import 'package:material_ui/material_ui.dart';

import 'src/love_app.dart';
import 'src/rust/api/core.dart';
import 'src/rust/frb_generated.dart';

/// Loads the native core, then starts the app shell. Only this needs the
/// native library; everything it starts lives in lib/src/ and is unit-tested.
Future<void> main() async {
  await RustLib.init();
  final info = await coreInfo();
  if (info.compatible) {
    await startupEvents(expectedAbi: info.abiVersion)
        .firstWhere((event) => event == StartupEvent.abiVerified);
  }
  runApp(LoveApp(info: info));
}
