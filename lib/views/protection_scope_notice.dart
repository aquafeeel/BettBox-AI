import 'package:material_ui/material_ui.dart';

/// Keep known acceptance failures visible even when the fixed route is healthy.
class ProtectionScopeNotice extends StatelessWidget {
  const ProtectionScopeNotice({super.key});

  @override
  Widget build(BuildContext context) => Semantics(
    container: true,
    child: Card(
      color: Theme.of(context).colorScheme.errorContainer,
      child: const Padding(
        padding: EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.warning_amber_rounded),
                SizedBox(width: 8),
                Expanded(child: Text('实验功能，暂勿用于真实账号')),
              ],
            ),
            SizedBox(height: 8),
            Text(
              '当前仅约束已登记的程序路径。未登记的子进程仍可能联网，'
              'Windows 代发的 DNS 查询尚未被阻断。'
              '即使显示“已阻断”，也不能据此认定软件已完全断网。',
            ),
          ],
        ),
      ),
    ),
  );
}
