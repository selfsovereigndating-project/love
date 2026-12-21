import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

import '../tool/bridge_checks.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('main loads a compatible core over the bridge', (tester) async {
    final version = await checkBridge();
    await tester.pumpAndSettle();
    expect(find.textContaining('Love core $version'), findsOneWidget);
  });
}
