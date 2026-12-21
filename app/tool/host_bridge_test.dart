import 'package:flutter_test/flutter_test.dart';

import '../integration_test/bridge_checks.dart';

void main() {
  testWidgets('desktop engine loads and displays the native Rust core', (
    tester,
  ) async {
    final version = await tester.runAsync(checkBridge);
    expect(version, isNotNull);
    await tester.pumpAndSettle();
    expect(find.textContaining('Love core $version'), findsOneWidget);
  });
}
