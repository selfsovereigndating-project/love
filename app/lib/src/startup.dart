import 'rust/api/core.dart';

/// The core ABI this build of the app was written against. It must match
/// `EXPECTED_ABI_VERSION` in rust/src/api/core.rs.
const expectedAbiVersion = 1;

/// Confirms over the startup stream that the core speaks [expectedAbiVersion].
///
/// Returns [info] unchanged when the stream reports `abiVerified`. If the
/// stream fails or closes first, returns [info] marked incompatible so the
/// shell shows its warning instead of never starting.
Future<CoreInfo> verifyStartup(
  CoreInfo info,
  Stream<StartupEvent> Function(int expectedAbi) events,
) async {
  if (!info.compatible) return info;
  try {
    await events(expectedAbiVersion)
        .firstWhere((event) => event == StartupEvent.abiVerified);
    return info;
  } catch (_) {
    return CoreInfo(
      version: info.version,
      abiVersion: info.abiVersion,
      compatible: false,
    );
  }
}
