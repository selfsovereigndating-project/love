import 'package:material_ui/material_ui.dart';

import 'core_status.dart';
import 'rust/api/core.dart';

/// The app shell: for now it only shows which core library it loaded.
class LoveApp extends StatelessWidget {
  const LoveApp({required this.info, super.key});

  /// The loaded core, as reported over the bridge.
  final CoreInfo info;

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Love',
    home: Scaffold(
      body: Center(child: CoreStatus(info: info)),
    ),
  );
}
