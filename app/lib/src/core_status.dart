import 'package:material_ui/material_ui.dart';

import 'rust/api/core.dart';

/// Shows the core's version, or a warning when its ABI does not match.
class CoreStatus extends StatelessWidget {
  const CoreStatus({required this.info, super.key});

  /// The loaded core, as reported over the bridge.
  final CoreInfo info;

  /// The line shown for [info].
  static String describe(CoreInfo info) => info.compatible
      ? 'Love core ${info.version} (ABI ${info.abiVersion})'
      : 'Incompatible Love core ${info.version} (ABI ${info.abiVersion})';

  @override
  Widget build(BuildContext context) =>
      Text(describe(info), key: const Key('core-status'));
}
