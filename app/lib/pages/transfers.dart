import 'dart:io';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../format.dart';
import '../main.dart';
import '../platform.dart';
import '../src/rust/api.dart' as rust;
import '../state.dart';

void _snack(BuildContext context, String text) =>
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));

/// File transfers, port forwards and the services this device exposes.
class TransfersPage extends StatelessWidget {
  const TransfersPage({super.key});

  @override
  Widget build(BuildContext context) {
    final state = AppScope.of(context);
    final s = state.status;
    if (s == null) return const Center(child: CircularProgressIndicator());
    final theme = Theme.of(context);
    Widget header(String text) => Padding(
          padding: const EdgeInsets.fromLTRB(16, 24, 16, 8),
          child: Text(text, style: theme.textTheme.titleSmall?.copyWith(color: theme.colorScheme.primary)),
        );
    final finished = s.transfers.any((t) => _finished(t.state));

    return Scaffold(
      floatingActionButton: s.peers.isEmpty
          ? null
          : FloatingActionButton.extended(
              icon: const Icon(Icons.upload_file),
              label: const Text('Send files'),
              onPressed: () => sendFilesFlow(context),
            ),
      body: CustomScrollView(slivers: [
        SliverAppBar.large(
          title: const Text('Transfers'),
          actions: [
            if (finished)
              IconButton(
                tooltip: 'Clear finished',
                icon: const Icon(Icons.clear_all),
                onPressed: () {
                  rust.clearTransfers();
                  state.refresh();
                },
              ),
          ],
        ),
        SliverList.list(children: [
          header('Files'),
          ListTile(
            leading: const Icon(Icons.download),
            title: Text(s.filesDir == null ? 'Receiving files is turned off' : 'Received files are saved to'),
            subtitle: s.filesDir == null ? const Text('Turn it on in Settings.') : SelectableText(s.filesDir!),
            onTap: s.filesDir == null ? null : () => Clipboard.setData(ClipboardData(text: s.filesDir!)),
          ),
          if (s.transfers.isEmpty)
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
              child: Text(
                s.peers.isEmpty
                    ? 'Pair a device to send files to it.'
                    : 'No transfers. Files sent to a device that is offline are sent when it connects.',
                style: theme.textTheme.bodyMedium?.copyWith(color: theme.colorScheme.onSurfaceVariant),
              ),
            ),
          for (final t in s.transfers) _TransferTile(t: t),
          header('Port forwarding'),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
            child: Text(
              'Reach a service of another device (e.g. ssh or a web server) through a port on this device. '
              'Devices only allow services they expose.',
              style: theme.textTheme.bodyMedium?.copyWith(color: theme.colorScheme.onSurfaceVariant),
            ),
          ),
          for (final f in s.forwards) _ForwardTile(f: f),
          if (s.peers.isNotEmpty)
            ListTile(
              leading: const Icon(Icons.add),
              title: const Text('Forward a port'),
              onTap: () => forwardPortFlow(context),
            ),
          header('Exposed by this device'),
          if (s.exposed.isEmpty)
            const ListTile(
              leading: Icon(Icons.shield_outlined),
              title: Text('Nothing'),
              subtitle: Text('Other devices can\'t reach any service of this one. Add services in Settings.'),
            ),
          for (final e in s.exposed)
            ListTile(
              leading: const Icon(Icons.lan_outlined),
              title: Text(e.name),
              subtitle: Text(e.target),
            ),
          const SizedBox(height: 96),
        ]),
      ]),
    );
  }
}

bool _finished(String state) => state == 'done' || state == 'failed' || state == 'cancelled';

class _TransferTile extends StatelessWidget {
  const _TransferTile({required this.t});
  final rust.TransferView t;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final size = t.size.toInt(), done = t.transferred.toInt();
    final progress = size == 0 ? 1.0 : done / size;
    final who = t.sending ? 'To ${t.deviceName}' : 'From ${t.deviceName}';
    final what = switch (t.state) {
      'queued' => 'Waiting for the device · ${formatBytes(size)}',
      'active' => '${formatBytes(done)} of ${formatBytes(size)}',
      'done' => '${t.sending ? 'Sent' : 'Received'} ${formatAgo(t.updatedMs)} · ${formatBytes(size)}',
      'cancelled' => 'Cancelled',
      _ => 'Failed',
    };
    final icon = switch (t.state) {
      'done' => Icons.check_circle_outline,
      'failed' => Icons.error_outline,
      'cancelled' => Icons.block,
      _ => t.sending ? Icons.upload : Icons.download,
    };
    return ListTile(
      leading: Icon(icon, color: t.state == 'failed' ? theme.colorScheme.error : null),
      title: Text(t.name, maxLines: 1, overflow: TextOverflow.ellipsis),
      subtitle: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text('$who · $what'),
        if (t.state == 'active')
          Padding(padding: const EdgeInsets.only(top: 6), child: LinearProgressIndicator(value: progress)),
        if (t.error != null)
          Text(t.error!, style: TextStyle(color: t.state == 'failed' ? theme.colorScheme.error : null)),
        if (!t.sending && t.state == 'done' && t.path != null)
          Text(t.path!, style: theme.textTheme.bodySmall),
      ]),
      isThreeLine: t.state == 'active' || t.error != null,
      trailing: _finished(t.state)
          ? null
          : IconButton(
              tooltip: 'Cancel',
              icon: const Icon(Icons.close),
              onPressed: () {
                try {
                  rust.cancelTransfer(id: t.id);
                } catch (e) {
                  _snack(context, errorText(e));
                }
                AppScope.of(context).refresh();
              },
            ),
      onTap: !t.sending && t.state == 'done' && t.path != null
          ? () {
              Clipboard.setData(ClipboardData(text: t.path!));
              _snack(context, 'Path copied');
            }
          : null,
    );
  }
}

class _ForwardTile extends StatelessWidget {
  const _ForwardTile({required this.f});
  final rust.ForwardView f;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final usage = f.connections > 0
        ? '${plural(f.connections, 'open connection')} · ${f.total} so far'
        : f.total > BigInt.zero
            ? '${f.total} connection${f.total == BigInt.one ? '' : 's'} so far'
            : 'Not used yet';
    return ListTile(
      leading: Icon(Icons.swap_horiz, color: f.error != null ? theme.colorScheme.error : null),
      title: Text('${f.listen} → ${f.service} on ${f.deviceName}'),
      subtitle: Text([
        usage,
        if (!f.persistent) 'until the daemon stops',
        if (f.error != null) f.error!,
      ].join('\n')),
      isThreeLine: f.error != null,
      trailing: IconButton(
        tooltip: 'Stop forwarding',
        icon: const Icon(Icons.delete_outline),
        onPressed: () => _removeForward(context, f),
      ),
      onTap: () {
        Clipboard.setData(ClipboardData(text: f.listen));
        _snack(context, 'Address copied');
      },
    );
  }
}

Future<void> _removeForward(BuildContext context, rust.ForwardView f) async {
  final state = AppScope.of(context);
  try {
    if (f.persistent) {
      // Forwards from the settings: remove the entry there.
      final page = state.settingsPage;
      if (!page.editable) {
        if (context.mounted) _snack(context, 'This forward is configured in ${page.location}; remove it there.');
        return;
      }
      final s = page.settings;
      final kept = s.forwards
          .where((c) => !(c.service == f.service &&
              _sameDevice(c.device, f) &&
              _sameListen(c.listen, f.listen)))
          .toList();
      await state.applySettings(_withForwards(s, kept));
    } else {
      rust.removeForward(id: f.id);
      state.refresh();
    }
  } catch (e) {
    if (context.mounted) _snack(context, errorText(e));
  }
}

bool _sameDevice(String configured, rust.ForwardView f) {
  final c = configured.trim().toLowerCase();
  if (c == f.deviceName.toLowerCase()) return true;
  try {
    return rust.normalizeDeviceId(id: configured) == f.deviceId;
  } catch (_) {
    return false;
  }
}

bool _sameListen(String configured, String actual) {
  final c = configured.trim();
  return c == actual || '127.0.0.1:$c' == actual;
}

rust.Settings _withForwards(rust.Settings s, List<rust.ForwardConfig> forwards) => rust.Settings(
      deviceName: s.deviceName,
      relayMode: s.relayMode,
      relayUrls: s.relayUrls,
      mdns: s.mdns,
      port: s.port,
      passwords: s.passwords,
      notes: s.notes,
      contacts: s.contacts,
      calendars: s.calendars,
      notesFolder: s.notesFolder,
      kdbxPath: s.kdbxPath,
      kdbxKeyfile: s.kdbxKeyfile,
      davEnabled: s.davEnabled,
      davPort: s.davPort,
      receiveFiles: s.receiveFiles,
      filesFolder: s.filesFolder,
      exposed: s.exposed,
      forwards: forwards,
    );

/// Ask which device, unless there is only one (and [alwaysAsk] isn't set).
Future<rust.PeerView?> _chooseDevice(BuildContext context, String title, {bool alwaysAsk = false}) async {
  final peers = AppScope.of(context).status?.peers ?? [];
  if (peers.isEmpty) return null;
  if (peers.length == 1 && !alwaysAsk) return peers.first;
  return showDialog<rust.PeerView>(
    context: context,
    builder: (context) => SimpleDialog(
      title: Text(title),
      children: [
        for (final p in peers)
          SimpleDialogOption(
            onPressed: () => Navigator.pop(context, p),
            child: ListTile(
              leading: Icon(p.connected ? Icons.link : Icons.link_off),
              title: Text(p.name),
              subtitle: Text(p.connected ? 'Connected' : 'Offline: files are sent when it connects'),
            ),
          ),
      ],
    ),
  );
}

/// Pick files (unless given) and queue them for a device (asks which one if not given).
Future<void> sendFilesFlow(BuildContext context, {rust.PeerView? device, PickedFiles? files}) async {
  // Files handed over by another app are only sent once the user picked the device.
  device ??= await _chooseDevice(context, files == null ? 'Send files to' : 'Send ${_count(files)} to',
      alwaysAsk: files != null);
  if (device == null || !context.mounted) {
    for (final t in files?.temporary ?? const <String>[]) {
      try {
        File(t).deleteSync();
      } catch (_) {}
    }
    return;
  }
  try {
    final picked = files ?? await pickFilesToSend();
    if (picked.isEmpty) return;
    final n = await sendPicked(device.id, picked);
    if (context.mounted) {
      AppScope.of(context).refresh();
      _snack(context, device.connected
          ? 'Sending ${plural(n, 'file')} to ${device.name}'
          : '${plural(n, 'file')} will be sent when ${device.name} connects');
    }
  } catch (e) {
    if (context.mounted) _snack(context, errorText(e));
  }
}

String _count(PickedFiles f) => plural(f.paths.length + f.temporary.length, 'file');

/// Forward a local port to a service of a device; saved in the settings.
Future<void> forwardPortFlow(BuildContext context, [rust.PeerView? device]) async {
  device ??= await _chooseDevice(context, 'Forward a port to');
  if (device == null || !context.mounted) return;
  final state = AppScope.of(context);
  final picked = await showDialog<(String, String)>(
    context: context,
    builder: (context) => _ForwardDialog(device: device!),
  );
  if (picked == null) return;
  final (service, listen) = picked;
  try {
    final page = state.settingsPage;
    if (!page.editable) {
      // Settings managed elsewhere (NixOS): forward until the daemon restarts.
      final f = await rust.addRuntimeForward(deviceId: device.id, service: service, listen: listen);
      state.refresh();
      if (context.mounted) {
        _snack(context, 'Forwarding ${f.listen} to $service on ${device.name} until the daemon restarts '
            '(add it to the daemon\'s configuration to keep it)');
      }
      return;
    }
    final s = page.settings;
    await state.applySettings(_withForwards(s, [
      ...s.forwards,
      rust.ForwardConfig(device: device.id, service: service, listen: listen),
    ]));
    final fwd = state.status?.forwards.where((f) => f.service == service && f.deviceId == device!.id).lastOrNull;
    if (context.mounted) {
      _snack(context, fwd?.error ?? 'Forwarding ${fwd?.listen ?? listen} to $service on ${device.name}');
    }
  } catch (e) {
    if (context.mounted) _snack(context, errorText(e));
  }
}

class _ForwardDialog extends StatefulWidget {
  const _ForwardDialog({required this.device});
  final rust.PeerView device;

  @override
  State<_ForwardDialog> createState() => _ForwardDialogState();
}

class _ForwardDialogState extends State<_ForwardDialog> {
  List<String>? _services;
  String? _error;
  String? _service;
  final _port = TextEditingController();

  @override
  void initState() {
    super.initState();
    rust.remoteServices(deviceId: widget.device.id).then((s) {
      if (mounted) setState(() => _services = s);
    }, onError: (Object e) {
      if (mounted) setState(() => _error = errorText(e));
    });
  }

  @override
  void dispose() {
    _port.dispose();
    super.dispose();
  }

  int? get _portValue {
    final p = int.tryParse(_port.text.trim());
    return p != null && p > 0 && p < 65536 ? p : null;
  }

  @override
  Widget build(BuildContext context) {
    final services = _services;
    Widget content;
    if (_error != null) {
      content = Text('Couldn\'t ask ${widget.device.name} for its services:\n\n$_error');
    } else if (services == null) {
      content = const Row(children: [
        CircularProgressIndicator(),
        SizedBox(width: 24),
        Expanded(child: Text('Asking the device…')),
      ]);
    } else if (services.isEmpty) {
      content = Text('${widget.device.name} doesn\'t expose any services. Add them in its settings '
          '(on Linux: [expose] in config.toml).');
    } else {
      content = Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
        RadioGroup<String>(
          groupValue: _service,
          onChanged: (v) => setState(() => _service = v),
          child: Column(children: [
            for (final s in services) RadioListTile<String>(value: s, title: Text(s), contentPadding: EdgeInsets.zero),
          ]),
        ),
        const SizedBox(height: 8),
        TextField(
          controller: _port,
          keyboardType: TextInputType.number,
          decoration: const InputDecoration(
            border: OutlineInputBorder(),
            labelText: 'Local port',
            helperText: 'Connect to 127.0.0.1 on this port to reach the service.',
            helperMaxLines: 2,
          ),
          onChanged: (_) => setState(() {}),
        ),
      ]);
    }
    return AlertDialog(
      scrollable: true,
      title: Text('Forward to ${widget.device.name}'),
      content: content,
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
        if (services != null && services.isNotEmpty)
          TextButton(
            onPressed: _service != null && _portValue != null
                ? () => Navigator.pop(context, (_service!, '$_portValue'))
                : null,
            child: const Text('Forward'),
          ),
      ],
    );
  }
}
