import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:love_app/main.dart';
import 'package:love_app/src/rust/api/core.dart';
import 'package:love_app/src/rust/frb_generated.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(RustLib.init);

  testWidgets('loads a compatible core over the bridge', (tester) async {
    final info = coreInfo();
    expect(info.compatible, isTrue);
    expect(info.abiVersion, 1);
    await tester.pumpWidget(LoveApp(info: info));
    expect(find.textContaining('Love core ${info.version}'), findsOneWidget);
  });
}
