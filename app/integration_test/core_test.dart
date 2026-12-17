import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:love_app/main.dart' as app;
import 'package:love_app/src/rust/api/core.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('main loads a compatible core over the bridge', (tester) async {
    await app.main();
    await tester.pumpAndSettle();
    final info = coreInfo();
    expect(info.compatible, isTrue);
    expect(info.abiVersion, 1);
    expect(find.textContaining('Love core ${info.version}'), findsOneWidget);
  });
}
