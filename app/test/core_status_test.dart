import 'package:flutter_test/flutter_test.dart';
import 'package:love_app/src/love_app.dart';
import 'package:love_app/src/core_status.dart';
import 'package:love_app/src/rust/api/core.dart';

void main() {
  const ok = CoreInfo(version: '0.0.0', abiVersion: 1, compatible: true);
  const bad = CoreInfo(version: '9.9.9', abiVersion: 7, compatible: false);

  test('describes a compatible core', () {
    expect(CoreStatus.describe(ok), 'Love core 0.0.0 (ABI 1)');
  });

  test('warns about an incompatible core', () {
    expect(CoreStatus.describe(bad), 'Incompatible Love core 9.9.9 (ABI 7)');
  });

  testWidgets('the shell shows the core status', (tester) async {
    await tester.pumpWidget(const LoveApp(info: ok));
    expect(find.text('Love core 0.0.0 (ABI 1)'), findsOneWidget);
  });
}
