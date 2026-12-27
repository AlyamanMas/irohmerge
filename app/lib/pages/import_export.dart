// Importing KeePass, vCard and iCalendar files, and exporting to them, so data can come
// from other apps and leave irohmerge at any time.

import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path_provider/path_provider.dart';

import '../main.dart';
import '../platform.dart';
import '../src/rust/api.dart' as rust;
import '../state.dart';

void _snack(BuildContext context, String text) =>
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text), duration: const Duration(seconds: 6)));

class ImportExportSection extends StatelessWidget {
  const ImportExportSection({super.key});

  @override
  Widget build(BuildContext context) {
    final status = AppScope.of(context).status;
    final unlocked = status?.vault == rust.VaultState.unlocked;
    return Column(children: [
      ListTile(
        leading: const Icon(Icons.file_open_outlined),
        title: const Text('Import a file'),
        subtitle: const Text('KeePass (.kdbx), contacts (.vcf) or calendar (.ics). '
            'Importing the same file again doesn\'t create duplicates.'),
        onTap: () => _import(context),
      ),
      ListTile(
        leading: const Icon(Icons.key_outlined),
        title: const Text('Export passwords'),
        subtitle: Text(unlocked
            ? 'A KeePass file with all entries and their history.'
            : 'Unlock the passwords first.'),
        enabled: unlocked,
        onTap: () => _export(context, 'passwords', 'kdbx'),
      ),
      ListTile(
        leading: const Icon(Icons.contacts_outlined),
        title: const Text('Export contacts'),
        subtitle: const Text('A vCard file (.vcf) for any contacts app.'),
        onTap: () => _export(context, 'contacts', 'vcf'),
      ),
      ListTile(
        leading: const Icon(Icons.event_outlined),
        title: const Text('Export calendars'),
        subtitle: const Text('An iCalendar file (.ics) with all events and tasks.'),
        onTap: () => _export(context, 'calendars', 'ics'),
      ),
    ]);
  }
}

Future<void> _import(BuildContext context) async {
  final picked = await pickFilesToSend(title: 'File to import');
  if (picked.isEmpty || !context.mounted) return;
  final path = [...picked.paths, ...picked.temporary].first;
  String? password;
  if (path.toLowerCase().endsWith('.kdbx')) {
    password = await _askPassword(context, 'Master password of the KeePass file', confirm: false);
    if (password == null) return;
  }
  if (!context.mounted) return;
  final summary = await _busy(context, 'Importing…', () => rust.importFile(path: path, password: password));
  for (final t in picked.temporary) {
    try {
      File(t).deleteSync();
    } catch (_) {}
  }
  if (summary != null && context.mounted) {
    AppScope.of(context).refresh();
    _snack(context, 'Imported: $summary');
  }
}

Future<void> _export(BuildContext context, String kind, String ext) async {
  String? password;
  if (kind == 'passwords') {
    password = await _askPassword(context, 'Master password for the exported file', confirm: true);
    if (password == null) return;
  }
  if (!context.mounted) return;
  final now = DateTime.now();
  final date = '${now.year}-${now.month.toString().padLeft(2, '0')}-${now.day.toString().padLeft(2, '0')}';
  final name = 'irohmerge-$kind-$date.$ext';
  // Exported into the app's cache first (readable by the daemon too, which may not see
  // /tmp), then saved where the user chooses.
  final dir = Directory('${(await getApplicationCacheDirectory()).path}${Platform.pathSeparator}export');
  await dir.create(recursive: true);
  final tmp = File('${dir.path}${Platform.pathSeparator}$name');
  if (!context.mounted) return;
  final count = await _busy(context, 'Exporting…',
      () => rust.exportFile(kind: kind, path: tmp.path, password: password, overwrite: true));
  if (count == null) return;
  try {
    final bytes = await tmp.readAsBytes();
    final uri = await FilePicker.saveFile(dialogTitle: 'Save $kind', fileName: name, bytes: bytes);
    if (uri != null && context.mounted) {
      _snack(context, 'Exported $count ${count == 1 ? 'item' : 'items'}'
          '${uri.scheme == 'file' ? ' to ${uri.toFilePath()}' : ''}');
    }
  } catch (e) {
    if (context.mounted) _snack(context, errorText(e));
  } finally {
    try {
      await tmp.delete();
    } catch (_) {}
  }
}

/// Run [f] with a progress dialog; shows errors. Returns null on error.
Future<T?> _busy<T>(BuildContext context, String text, Future<T> Function() f) async {
  showDialog(
    context: context,
    barrierDismissible: false,
    builder: (_) => AlertDialog(content: Row(children: [
      const CircularProgressIndicator(),
      const SizedBox(width: 24),
      Expanded(child: Text(text)),
    ])),
  );
  try {
    return await f();
  } catch (e) {
    if (context.mounted) _snack(context, errorText(e));
    return null;
  } finally {
    if (context.mounted) Navigator.of(context).pop();
  }
}

Future<String?> _askPassword(BuildContext context, String title, {required bool confirm}) {
  final a = TextEditingController(), b = TextEditingController();
  return showDialog<String>(
    context: context,
    builder: (context) => StatefulBuilder(builder: (context, setState) {
      final mismatch = confirm && a.text != b.text;
      final valid = !mismatch && (!confirm || a.text.length >= 8);
      return AlertDialog(
        scrollable: true,
        title: Text(title),
        content: Column(mainAxisSize: MainAxisSize.min, children: [
          TextField(
            controller: a,
            obscureText: true,
            autofocus: true,
            decoration: InputDecoration(
              border: const OutlineInputBorder(),
              labelText: 'Password',
              helperText: confirm ? 'At least 8 characters' : null,
            ),
            onChanged: (_) => setState(() {}),
          ),
          if (confirm) ...[
            const SizedBox(height: 12),
            TextField(
              controller: b,
              obscureText: true,
              decoration: InputDecoration(
                border: const OutlineInputBorder(),
                labelText: 'Repeat',
                errorText: mismatch && b.text.isNotEmpty ? 'Doesn\'t match' : null,
              ),
              onChanged: (_) => setState(() {}),
            ),
          ],
        ]),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
          TextButton(onPressed: valid ? () => Navigator.pop(context, a.text) : null, child: const Text('OK')),
        ],
      );
    }),
  );
}
