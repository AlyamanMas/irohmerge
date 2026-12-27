import 'dart:async';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_zxing/scanner.dart';

import '../format.dart';
import '../main.dart';
import '../src/rust/api.dart' as rust;
import '../state.dart';
import 'transfers.dart';

class DevicesPage extends StatelessWidget {
  const DevicesPage({super.key});

  @override
  Widget build(BuildContext context) {
    final state = AppScope.of(context);
    final s = state.status;
    if (s == null) return const Center(child: CircularProgressIndicator());
    return Scaffold(
      floatingActionButton: FloatingActionButton.extended(
        icon: const Icon(Icons.add_link),
        label: const Text('Pair device'),
        onPressed: () => Navigator.of(context).push(MaterialPageRoute(builder: (_) => const PairPage())),
      ),
      body: CustomScrollView(slivers: [
        SliverAppBar.large(
          title: const Text('Devices'),
          actions: [
            IconButton(
              tooltip: 'Connect now',
              icon: const Icon(Icons.refresh),
              onPressed: () => rust.syncNow(),
            ),
          ],
        ),
        SliverList.list(children: [
          ListTile(
            leading: const Icon(Icons.smartphone),
            title: Text('${s.deviceName} (this device)'),
            subtitle: Text(s.deviceId, style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
            trailing: IconButton(
              tooltip: 'Show device ID',
              icon: const Icon(Icons.qr_code),
              onPressed: () => _showId(context, s.deviceId),
            ),
          ),
          const Divider(),
          if (s.peers.isEmpty)
            const Padding(
              padding: EdgeInsets.all(24),
              child: Text(
                'No other devices yet. Tap "Pair device" here and on another device: '
                'one shows a code, the other scans or types it.',
                textAlign: TextAlign.center,
              ),
            ),
          for (final p in s.peers)
            ListTile(
              leading: Icon(
                !p.connected
                    ? Icons.link_off
                    : p.path == 'relay'
                        ? Icons.cloud_sync_outlined
                        : Icons.link,
                color: p.connected ? Theme.of(context).colorScheme.primary : null,
              ),
              title: Text(p.name.isEmpty ? 'Unnamed device' : p.name),
              subtitle: Text(peerSummary(p)),
              onTap: () => _deviceDetails(context, p.id),
            ),
          const SizedBox(height: 96),
        ]),
      ]),
    );
  }

  void _showId(BuildContext context, String id) {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('This device'),
        content: Column(mainAxisSize: MainAxisSize.min, children: [
          _Qr(data: id),
          const SizedBox(height: 12),
          SelectableText(id, style: const TextStyle(fontFamily: 'monospace'), textAlign: TextAlign.center),
        ]),
        actions: [
          TextButton(
            onPressed: () => Clipboard.setData(ClipboardData(text: id)),
            child: const Text('Copy'),
          ),
          TextButton(onPressed: () => Navigator.pop(context), child: const Text('Close')),
        ],
      ),
    );
  }

  void _deviceDetails(BuildContext context, String id) {
    showModalBottomSheet(
      context: context,
      showDragHandle: true,
      isScrollControlled: true,
      builder: (context) => _DeviceSheet(id: id),
    );
  }
}

/// One line about a device for lists.
String peerSummary(rust.PeerView p) {
  if (!p.connected) {
    return p.lastSeenMs == null ? 'Not connected yet' : 'Offline · last seen ${formatAgo(p.lastSeenMs)}';
  }
  final how = p.path == 'relay' ? 'via relay' : 'directly';
  final sync = switch (p.inSync) {
    true => 'up to date',
    false when p.pendingDocs > 0 => 'syncing ${plural(p.pendingDocs, 'item')}',
    _ => 'comparing',
  };
  return 'Connected $how · ${p.rttMs} ms · $sync';
}

/// Details of a device, kept current while open.
class _DeviceSheet extends StatelessWidget {
  const _DeviceSheet({required this.id});
  final String id;

  @override
  Widget build(BuildContext context) {
    final state = AppScope.of(context);
    final p = state.status?.peers.where((p) => p.id == id).firstOrNull;
    if (p == null) return const SizedBox(height: 120, child: Center(child: Text('Device removed')));
    final theme = Theme.of(context);
    Widget row(IconData icon, String title, String value) => ListTile(
          dense: true,
          contentPadding: EdgeInsets.zero,
          leading: Icon(icon),
          title: Text(title),
          subtitle: SelectableText(value),
        );
    final collections = p.collections.where((c) => c != 'group').join(', ');
    return SafeArea(
      child: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(24, 0, 24, 24),
        child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(p.name, style: theme.textTheme.titleLarge),
          const SizedBox(height: 8),
          SelectableText(p.id, style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
          const SizedBox(height: 8),
          if (p.connected) ...[
            row(
              p.path == 'relay' ? Icons.cloud_sync_outlined : Icons.link,
              p.path == 'relay' ? 'Connected through a relay' : 'Connected directly',
              p.path == 'relay'
                  ? '${p.remote}\nNo direct path through the NATs (yet); traffic stays end-to-end encrypted.'
                  : p.remote,
            ),
            if (p.otherPaths.isNotEmpty) row(Icons.alt_route, 'Other paths', p.otherPaths.join('\n')),
            row(Icons.timer_outlined, 'Round trip', '${p.rttMs} ms · connected ${formatSince(p.connectedSinceMs)}'),
            row(Icons.data_usage, 'Traffic',
                '${formatBytes(p.sentBytes.toInt())} sent · ${formatBytes(p.receivedBytes.toInt())} received'),
            row(
              p.inSync == true ? Icons.check_circle_outline : Icons.sync,
              'Sync',
              p.inSync == true
                  ? 'Up to date${p.lastChangeMs != null ? ' · last change ${formatAgo(p.lastChangeMs)}' : ''}'
                  : p.pendingDocs > 0
                      ? 'Syncing ${plural(p.pendingDocs, 'item')}'
                      : 'Comparing',
            ),
            if (collections.isNotEmpty) row(Icons.folder_shared_outlined, 'Syncs', collections),
          ] else ...[
            row(Icons.link_off, 'Not connected', 'Last seen ${formatAgo(p.lastSeenMs)}'),
            row(Icons.history, 'Last fully synced', formatAgo(p.lastSyncedMs)),
          ],
          const SizedBox(height: 16),
          Wrap(spacing: 8, runSpacing: 8, children: [
            FilledButton.tonalIcon(
              icon: const Icon(Icons.upload_file),
              label: const Text('Send files'),
              onPressed: () => sendFilesFlow(context, device: p),
            ),
            FilledButton.tonalIcon(
              icon: const Icon(Icons.swap_horiz),
              label: const Text('Forward a port'),
              onPressed: p.connected ? () => forwardPortFlow(context, p) : null,
            ),
          ]),
          const SizedBox(height: 24),
          FilledButton.tonalIcon(
            icon: const Icon(Icons.delete_forever),
            label: const Text('Remove from group'),
            style: FilledButton.styleFrom(
              foregroundColor: theme.colorScheme.onErrorContainer,
              backgroundColor: theme.colorScheme.errorContainer,
            ),
            onPressed: () async {
              final ok = await showDialog<bool>(
                context: context,
                builder: (context) => AlertDialog(
                  title: Text('Remove ${p.name}?'),
                  content: const Text(
                    'No device in the group will sync with it again. It keeps the data it already has. '
                    'This can\'t be undone.',
                  ),
                  actions: [
                    TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
                    TextButton(onPressed: () => Navigator.pop(context, true), child: const Text('Remove')),
                  ],
                ),
              );
              if (ok != true || !context.mounted) return;
              try {
                rust.removeDevice(id: p.id);
              } catch (e) {
                if (context.mounted) _snack(context, errorText(e));
              }
              if (context.mounted) Navigator.pop(context);
            },
          ),
        ]),
      ),
    );
  }
}

void _snack(BuildContext context, String text) =>
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));

class _Qr extends StatelessWidget {
  const _Qr({required this.data});
  final String data;

  @override
  Widget build(BuildContext context) {
    // Dark modules on a light background regardless of theme, so every scanner can read it.
    return Container(
      color: Colors.white,
      padding: const EdgeInsets.all(12),
      child: BarcodeView(data, width: 220),
    );
  }
}

/// Pairing: show a code for the other device, or scan/enter the other device's code.
class PairPage extends StatelessWidget {
  const PairPage({super.key});

  @override
  Widget build(BuildContext context) {
    final canScan = Platform.isAndroid;
    return DefaultTabController(
      length: canScan ? 3 : 2,
      child: Scaffold(
        appBar: AppBar(
          title: const Text('Pair a device'),
          bottom: TabBar(tabs: [
            const Tab(icon: Icon(Icons.qr_code_2), text: 'Show code'),
            if (canScan) const Tab(icon: Icon(Icons.qr_code_scanner), text: 'Scan'),
            const Tab(icon: Icon(Icons.keyboard), text: 'Enter code'),
          ]),
        ),
        body: TabBarView(children: [
          const _ShowCode(),
          if (canScan) const _ScanCode(),
          const _EnterCode(),
        ]),
      ),
    );
  }
}

class _ShowCode extends StatefulWidget {
  const _ShowCode();

  @override
  State<_ShowCode> createState() => _ShowCodeState();
}

class _ShowCodeState extends State<_ShowCode> {
  rust.InviteView? _invite;
  String? _error;
  int _peersBefore = 0;
  Timer? _timer;
  DateTime? _expires;

  @override
  void initState() {
    super.initState();
    _create();
  }

  void _create() {
    try {
      _invite = rust.invite();
      _expires = DateTime.now().add(Duration(seconds: _invite!.expiresInSecs.toInt()));
      _peersBefore = rust.status().peers.length;
      _timer?.cancel();
      _timer = Timer.periodic(const Duration(seconds: 1), (_) => _tick());
    } catch (e) {
      _error = errorText(e);
    }
    setState(() {});
  }

  void _tick() {
    if (!mounted) return;
    try {
      final peers = rust.status().peers;
      if (peers.length > _peersBefore) {
        _timer?.cancel();
        _snack(context, 'Paired with ${peers.last.name}');
        Navigator.of(context).pop();
        return;
      }
    } catch (_) {}
    setState(() {});
  }

  @override
  void dispose() {
    _timer?.cancel();
    try {
      rust.cancelInvite();
    } catch (_) {}
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_error != null) return Center(child: Text(_error!));
    final inv = _invite;
    if (inv == null) return const Center(child: CircularProgressIndicator());
    final left = _expires!.difference(DateTime.now());
    final expired = left.isNegative;
    return ListView(padding: const EdgeInsets.all(24), children: [
      const Text(
        'On the other device, choose "Pair device" and scan this code, or type the code below '
        '(on Linux: irohmerge join <code>).',
        textAlign: TextAlign.center,
      ),
      const SizedBox(height: 24),
      Center(child: expired ? const Icon(Icons.timer_off, size: 120) : _Qr(data: inv.uri)),
      const SizedBox(height: 24),
      SelectableText(inv.code,
          textAlign: TextAlign.center, style: const TextStyle(fontFamily: 'monospace', fontSize: 16)),
      const SizedBox(height: 8),
      Text(
        expired ? 'This code expired.' : 'Works once · expires in ${left.inMinutes}:${(left.inSeconds % 60).toString().padLeft(2, '0')}',
        textAlign: TextAlign.center,
      ),
      const SizedBox(height: 16),
      Wrap(alignment: WrapAlignment.center, spacing: 8, children: [
        OutlinedButton.icon(
          icon: const Icon(Icons.copy),
          label: const Text('Copy code'),
          onPressed: () => Clipboard.setData(ClipboardData(text: inv.code)),
        ),
        OutlinedButton.icon(icon: const Icon(Icons.refresh), label: const Text('New code'), onPressed: _create),
      ]),
    ]);
  }
}

Future<void> _join(BuildContext context, String code) async {
  String? error;
  String? name;
  var force = false;
  for (var attempt = 0; attempt < 2; attempt++) {
    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (_) => const AlertDialog(content: Row(children: [
        CircularProgressIndicator(),
        SizedBox(width: 24),
        Expanded(child: Text('Connecting to the other device…')),
      ])),
    );
    try {
      name = await rust.join(code: code, force: force);
      error = null;
    } catch (e) {
      error = errorText(e);
    }
    if (!context.mounted) return;
    Navigator.of(context).pop();
    if (error != null && error.contains('already paired') && !force) {
      final leave = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: const Text('Leave current devices?'),
          content: Text('$error\n\nJoining the other device\'s group disconnects this device from its current devices.'),
          actions: [
            TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
            TextButton(onPressed: () => Navigator.pop(context, true), child: const Text('Join anyway')),
          ],
        ),
      );
      if (leave != true || !context.mounted) return;
      force = true;
      continue;
    }
    break;
  }
  if (!context.mounted) return;
  if (error != null) {
    _snack(context, error);
  } else {
    _snack(context, 'Paired with $name');
    Navigator.of(context).pop();
  }
}

class _ScanCode extends StatefulWidget {
  const _ScanCode();

  @override
  State<_ScanCode> createState() => _ScanCodeState();
}

class _ScanCodeState extends State<_ScanCode> {
  bool _handled = false;
  // The camera keeps seeing the code: a code that failed isn't tried again by itself.
  String? _tried;

  @override
  Widget build(BuildContext context) {
    return Stack(children: [
      // zxing-cpp (the engine Binary Eye uses): fast and fully open source.
      BarcodeScanner(
        template: const ScannerTemplate.minimal(),
        onDetect: (capture) {
          final value = capture.barcode.text;
          if (_handled || value == _tried || !value.startsWith('irohmerge:pair')) return;
          _handled = true;
          _tried = value;
          _join(context, value).whenComplete(() => _handled = false);
        },
      ),
      const Align(
        alignment: Alignment.bottomCenter,
        child: Padding(
          padding: EdgeInsets.all(24),
          child: Card(
            child: Padding(
              padding: EdgeInsets.all(12),
              child: Text('Point the camera at the code shown on the other device'),
            ),
          ),
        ),
      ),
    ]);
  }
}

class _EnterCode extends StatefulWidget {
  const _EnterCode();

  @override
  State<_EnterCode> createState() => _EnterCodeState();
}

class _EnterCodeState extends State<_EnterCode> {
  final _controller = TextEditingController();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return ListView(padding: const EdgeInsets.all(24), children: [
      const Text('Type or paste the pairing code shown on the other device.'),
      const SizedBox(height: 16),
      TextField(
        controller: _controller,
        decoration: InputDecoration(
          border: const OutlineInputBorder(),
          labelText: 'Pairing code',
          suffixIcon: IconButton(
            icon: const Icon(Icons.paste),
            onPressed: () async {
              final data = await Clipboard.getData('text/plain');
              if (data?.text != null) _controller.text = data!.text!.trim();
            },
          ),
        ),
        minLines: 2,
        maxLines: 4,
        style: const TextStyle(fontFamily: 'monospace'),
        textCapitalization: TextCapitalization.characters,
      ),
      const SizedBox(height: 16),
      FilledButton(
        onPressed: () {
          final code = _controller.text.trim();
          if (code.isNotEmpty) _join(context, code);
        },
        child: const Text('Pair'),
      ),
    ]);
  }
}
