import 'package:material_ui/material_ui.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../main.dart';
import 'import_export.dart';
import '../platform.dart';
import '../src/rust/api.dart' as rust;
import '../state.dart';

void _snack(BuildContext context, String text) =>
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));

/// Edits a copy of the settings; "Apply" saves them and restarts sync with them.
class SettingsPage extends StatefulWidget {
  const SettingsPage({super.key});

  @override
  State<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<SettingsPage> {
  rust.Settings? _saved;
  String? _loadError;
  late _Draft _d;
  bool _editable = true;
  String _location = '';
  int _version = -1;
  // Rebuilds text fields with initial values after reloading.
  Key _formKey = UniqueKey();
  bool _busy = false;
  bool _filesAccess = true;
  bool _battery = true;
  final Map<String, bool> _systemSync = {'contacts': false, 'calendars': false};

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final state = AppScope.of(context);
    // Load, and reload when settings were applied elsewhere (unless editing).
    if (_saved == null || (_version != state.settingsVersion && !_dirty)) {
      _load(state);
      _refreshPlatform();
    }
  }

  void _load(AppState state) {
    try {
      final page = state.settingsPage;
      _saved = page.settings;
      _editable = page.editable;
      _location = page.location;
      _loadError = null;
    } catch (e) {
      // Keep showing what was loaded before, if anything; otherwise the error.
      _loadError = errorText(e);
      if (_saved == null) return;
    }
    _version = state.settingsVersion;
    _d = _Draft.of(_saved!);
    _formKey = UniqueKey();
  }

  Future<void> _refreshPlatform() async {
    final files = await Glue.hasAllFilesAccess();
    final battery = await Glue.ignoresBatteryOptimizations();
    final contacts = await Glue.systemSyncEnabled('contacts');
    final calendars = await Glue.systemSyncEnabled('calendars');
    if (!mounted) return;
    setState(() {
      _filesAccess = files;
      _battery = battery;
      _systemSync['contacts'] = contacts;
      _systemSync['calendars'] = calendars;
    });
  }

  // The generated Settings compares lists by identity, so compare by content here.
  bool get _dirty {
    final a = _d.toSettings(), b = _saved!;
    return !listEquals(a.relayUrls, b.relayUrls) ||
        a.deviceName != b.deviceName ||
        a.relayMode != b.relayMode ||
        a.mdns != b.mdns ||
        a.port != b.port ||
        a.passwords != b.passwords ||
        a.notes != b.notes ||
        a.contacts != b.contacts ||
        a.calendars != b.calendars ||
        a.notesFolder != b.notesFolder ||
        a.kdbxPath != b.kdbxPath ||
        a.kdbxKeyfile != b.kdbxKeyfile ||
        a.davEnabled != b.davEnabled ||
        a.davPort != b.davPort ||
        a.receiveFiles != b.receiveFiles ||
        a.filesFolder != b.filesFolder ||
        !listEquals(a.exposed, b.exposed) ||
        !listEquals(a.forwards, b.forwards);
  }

  Future<void> _apply() async {
    setState(() => _busy = true);
    final s = _d.toSettings();
    try {
      final state = AppScope.of(context);
      await state.applySettings(s);
      _saved = s;
      _version = state.settingsVersion;
      if (mounted) _snack(context, 'Settings applied.');
    } catch (e) {
      if (mounted) _snack(context, errorText(e));
    }
    if (mounted) setState(() => _busy = false);
  }

  @override
  Widget build(BuildContext context) {
    final status = AppScope.of(context).status;
    final theme = Theme.of(context);
    if (_saved == null) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Text("Can't load the settings", style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            Text(_loadError ?? '', textAlign: TextAlign.center),
            const SizedBox(height: 16),
            FilledButton(
              onPressed: () => setState(() => _load(AppScope.of(context))),
              child: const Text('Try again'),
            ),
          ]),
        ),
      );
    }
    Widget header(String text) => Padding(
          padding: const EdgeInsets.fromLTRB(16, 24, 16, 8),
          child: Text(text, style: theme.textTheme.titleSmall?.copyWith(color: theme.colorScheme.primary)),
        );

    return Scaffold(
      floatingActionButton: _dirty && _editable
          ? FloatingActionButton.extended(
              onPressed: _busy ? null : _apply,
              icon: _busy
                  ? const SizedBox.square(dimension: 20, child: CircularProgressIndicator())
                  : const Icon(Icons.check),
              label: const Text('Apply'),
            )
          : null,
      body: CustomScrollView(key: _formKey, slivers: [
        const SliverAppBar.large(title: Text('Settings')),
        SliverList.list(children: [
          if (Glue.usesDaemon)
            Card(
              margin: const EdgeInsets.fromLTRB(16, 0, 16, 16),
              color: _editable ? null : theme.colorScheme.secondaryContainer,
              child: ListTile(
                leading: Icon(_editable ? Icons.description_outlined : Icons.lock_outline),
                title: Text(_editable ? 'Settings of the irohmerge daemon' : 'Managed outside this app'),
                subtitle: Text(_editable
                    ? 'Saved in $_location'
                    : 'These settings come from $_location and can\'t be changed here '
                        '(e.g. the NixOS module generates them).'),
              ),
            ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16),
            child: TextFormField(
              initialValue: _d.deviceName,
              decoration: const InputDecoration(border: OutlineInputBorder(), labelText: 'Device name'),
              onChanged: (v) => setState(() => _d.deviceName = v),
            ),
          ),
          if (Glue.isAndroid && (!_filesAccess || !_battery)) ...[
            header('Permissions'),
            if (!_filesAccess)
              ListTile(
                leading: const Icon(Icons.folder_open),
                title: const Text('Allow access to files'),
                subtitle: const Text('Needed for the notes folder and the KeePass file, so other apps can open them.'),
                trailing: const Icon(Icons.open_in_new),
                onTap: () async {
                  await Glue.requestAllFilesAccess();
                  _refreshPlatform();
                },
              ),
            if (!_battery)
              ListTile(
                leading: const Icon(Icons.battery_alert),
                title: const Text('Sync in the background'),
                subtitle: const Text('Exempt irohmerge from battery optimisation so it can keep syncing.'),
                trailing: const Icon(Icons.open_in_new),
                onTap: () async {
                  await Glue.requestIgnoreBatteryOptimizations();
                  _refreshPlatform();
                },
              ),
          ],
          header('Passwords'),
          SwitchListTile(
            secondary: const Icon(Icons.key),
            title: const Text('Sync passwords'),
            value: _d.passwords,
            onChanged: (v) => setState(() => _d.passwords = v),
          ),
          if (_d.passwords)
            _PathTile(
              icon: Icons.description,
              title: 'KeePass file',
              value: _d.kdbxPath,
              hint: 'Open it with KeePassDX or KeePassXC. Created if it doesn\'t exist.',
              defaultValue: Glue.defaultKdbxPath,
              onChanged: (v) => setState(() => _d.kdbxPath = v),
            ),
          if (_d.passwords && _d.kdbxPath.isNotEmpty)
            _PathTile(
              icon: Icons.vpn_key,
              title: 'KeePass key file (optional)',
              value: _d.kdbxKeyfile,
              hint: 'Only if the KeePass file uses a key file.',
              onChanged: (v) => setState(() => _d.kdbxKeyfile = v),
            ),
          header('Notes'),
          SwitchListTile(
            secondary: const Icon(Icons.notes),
            title: const Text('Sync notes'),
            value: _d.notes,
            onChanged: (v) => setState(() => _d.notes = v),
          ),
          if (_d.notes)
            _PathTile(
              icon: Icons.folder,
              title: 'Notes folder',
              value: _d.notesFolder,
              hint: 'Markdown files, e.g. for Markor or Obsidian.',
              defaultValue: Glue.defaultNotesFolder,
              onChanged: (v) => setState(() => _d.notesFolder = v),
            ),
          header('Contacts and calendars'),
          SwitchListTile(
            secondary: const Icon(Icons.contacts),
            title: const Text('Sync contacts'),
            value: _d.contacts,
            onChanged: (v) => setState(() => _d.contacts = v),
          ),
          SwitchListTile(
            secondary: const Icon(Icons.event),
            title: const Text('Sync calendars'),
            value: _d.calendars,
            onChanged: (v) => setState(() => _d.calendars = v),
          ),
          if (Glue.isAndroid)
            for (final kind in ['contacts', 'calendars'])
              if (kind == 'contacts' ? _saved!.contacts : _saved!.calendars)
                SwitchListTile(
                  secondary: const Icon(Icons.phone_android),
                  title: Text(kind == 'contacts' ? 'Show in the phone\'s contacts' : 'Show in the phone\'s calendar'),
                  subtitle: const Text('Any contacts or calendar app can then use them.'),
                  value: _systemSync[kind]!,
                  onChanged: (v) async {
                    final on = await Glue.setSystemSync(kind, v);
                    if (!on && v && context.mounted) {
                      _snack(context, 'Permission needed to access ${kind == 'contacts' ? 'contacts' : 'calendars'}.');
                    }
                    setState(() => _systemSync[kind] = on);
                  },
                ),
          SwitchListTile(
            secondary: const Icon(Icons.dns),
            title: const Text('Local CalDAV/CardDAV server'),
            subtitle: Text(Glue.isAndroid
                ? 'For apps like DAVx5 or Thunderbird on this device.'
                : 'Connect Thunderbird, Outlook (with a CalDAV plugin) or other apps.'),
            value: _d.davEnabled,
            onChanged: (v) => setState(() => _d.davEnabled = v),
          ),
          if (status != null && status.davEnabled && _saved!.davEnabled)
            ListTile(
              leading: const SizedBox(),
              title: Text(status.davUrl),
              subtitle: Text('User ${status.davUsername} · password ${status.davPassword}'),
              trailing: IconButton(
                tooltip: 'Copy password',
                icon: const Icon(Icons.copy),
                onPressed: () => Clipboard.setData(ClipboardData(text: status.davPassword)),
              ),
            ),
          header('Files'),
          SwitchListTile(
            secondary: const Icon(Icons.download),
            title: const Text('Receive files'),
            subtitle: const Text('Files sent from your other devices are saved without asking.'),
            value: _d.receiveFiles,
            onChanged: (v) => setState(() => _d.receiveFiles = v),
          ),
          if (_d.receiveFiles)
            _PathTile(
              icon: Icons.folder,
              title: 'Folder for received files',
              value: _d.filesFolder,
              hint: status?.filesDir != null && _d.filesFolder.isEmpty
                  ? 'Default: ${status!.filesDir}'
                  : 'Default: the downloads folder.',
              onChanged: (v) => setState(() => _d.filesFolder = v),
            ),
          header('Port forwarding'),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
            child: Text(
              'Services other devices may reach through a forwarded port. Nothing else on this device '
              'or its network is reachable.',
              style: theme.textTheme.bodyMedium?.copyWith(color: theme.colorScheme.onSurfaceVariant),
            ),
          ),
          for (final (i, e) in _d.exposed.indexed)
            ListTile(
              leading: const Icon(Icons.lan_outlined),
              title: Text(e.name),
              subtitle: Text(e.target),
              trailing: IconButton(
                tooltip: 'Stop exposing',
                icon: const Icon(Icons.delete_outline),
                onPressed: () => setState(() => _d.exposed.removeAt(i)),
              ),
            ),
          ListTile(
            leading: const Icon(Icons.add),
            title: const Text('Expose a service'),
            onTap: () async {
              final e = await showDialog<rust.ExposedService>(context: context, builder: (_) => const _ExposeDialog());
              if (e != null) setState(() => _d.exposed.add(e));
            },
          ),
          if (_d.forwards.isNotEmpty)
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 16, 16, 0),
              child: Text('Ports forwarded to other devices', style: theme.textTheme.titleSmall),
            ),
          for (final (i, f) in _d.forwards.indexed)
            ListTile(
              leading: const Icon(Icons.swap_horiz),
              title: Text('${f.listen} → ${f.service}'),
              subtitle: Text('on ${_deviceName(status, f.device)}'),
              trailing: IconButton(
                tooltip: 'Stop forwarding',
                icon: const Icon(Icons.delete_outline),
                onPressed: () => setState(() => _d.forwards.removeAt(i)),
              ),
            ),
          header('Import and export'),
          const ImportExportSection(),
          header('Network'),
          RadioGroup<String>(
            groupValue: _d.relayMode,
            onChanged: (v) => setState(() => _d.relayMode = v ?? 'default'),
            child: const Column(children: [
              RadioListTile(
                value: 'default',
                title: Text('Public relays'),
                subtitle: Text('iroh\'s relays help devices behind NATs connect. Traffic stays end-to-end encrypted.'),
              ),
              RadioListTile(value: 'custom', title: Text('My own relay')),
              RadioListTile(
                value: 'disabled',
                title: Text('No relays'),
                subtitle: Text('Only direct connections, e.g. within the same network.'),
              ),
            ]),
          ),
          if (_d.relayMode == 'custom')
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
              child: TextFormField(
                initialValue: _d.relayUrls,
                decoration: const InputDecoration(
                  border: OutlineInputBorder(),
                  labelText: 'Relay URLs (one per line)',
                  hintText: 'https://relay.example.org',
                ),
                minLines: 1,
                maxLines: 4,
                keyboardType: TextInputType.url,
                onChanged: (v) => setState(() => _d.relayUrls = v),
              ),
            ),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
            child: TextFormField(
              initialValue: _d.port == 0 ? '' : '${_d.port}',
              decoration: const InputDecoration(
                border: OutlineInputBorder(),
                labelText: 'Fixed port (optional)',
                helperText: 'Only needed for direct connections without relays through a firewall.',
              ),
              keyboardType: TextInputType.number,
              onChanged: (v) => setState(() => _d.port = int.tryParse(v)?.clamp(0, 65535) ?? 0),
            ),
          ),
          SwitchListTile(
            secondary: const Icon(Icons.wifi),
            title: const Text('Find devices on the local network'),
            subtitle: const Text('Sync without internet when devices share a network.'),
            value: _d.mdns,
            onChanged: (v) => setState(() => _d.mdns = v),
          ),
          const SizedBox(height: 96),
        ]),
      ]),
    );
  }
}

String _deviceName(rust.StatusView? status, String device) {
  for (final p in status?.peers ?? <rust.PeerView>[]) {
    if (p.id == device || p.name.toLowerCase() == device.toLowerCase()) return p.name;
  }
  return device;
}

class _ExposeDialog extends StatefulWidget {
  const _ExposeDialog();

  @override
  State<_ExposeDialog> createState() => _ExposeDialogState();
}

class _ExposeDialogState extends State<_ExposeDialog> {
  final _name = TextEditingController();
  final _target = TextEditingController(text: '127.0.0.1:');

  @override
  void dispose() {
    _name.dispose();
    _target.dispose();
    super.dispose();
  }

  bool get _valid {
    final name = _name.text.trim();
    final t = _target.text.trim();
    final i = t.lastIndexOf(':');
    final port = i > 0 ? int.tryParse(t.substring(i + 1)) : null;
    return RegExp(r'^[A-Za-z0-9._-]+$').hasMatch(name) && port != null && port > 0 && port < 65536;
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      scrollable: true,
      title: const Text('Expose a service'),
      content: Column(mainAxisSize: MainAxisSize.min, children: [
        TextField(
          controller: _name,
          decoration: const InputDecoration(
            border: OutlineInputBorder(),
            labelText: 'Name',
            hintText: 'ssh',
            helperText: 'Other devices ask for the service by this name.',
          ),
          onChanged: (_) => setState(() {}),
        ),
        const SizedBox(height: 16),
        TextField(
          controller: _target,
          decoration: const InputDecoration(
            border: OutlineInputBorder(),
            labelText: 'Address',
            helperText: 'host:port, e.g. 127.0.0.1:22',
          ),
          keyboardType: TextInputType.url,
          onChanged: (_) => setState(() {}),
        ),
      ]),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
        TextButton(
          onPressed: _valid
              ? () => Navigator.pop(context, rust.ExposedService(name: _name.text.trim(), target: _target.text.trim()))
              : null,
          child: const Text('Add'),
        ),
      ],
    );
  }
}

class _PathTile extends StatelessWidget {
  const _PathTile({
    required this.icon,
    required this.title,
    required this.value,
    required this.hint,
    required this.onChanged,
    this.defaultValue,
  });
  final IconData icon;
  final String title;
  final String value;
  final String hint;
  final Future<String> Function()? defaultValue;
  final ValueChanged<String> onChanged;

  @override
  Widget build(BuildContext context) {
    return ListTile(
      leading: Icon(icon),
      title: Text(title),
      subtitle: Text(value.isEmpty ? hint : value),
      trailing: const Icon(Icons.edit),
      onTap: () async {
        final c = TextEditingController(text: value.isEmpty && defaultValue != null ? await defaultValue!() : value);
        if (!context.mounted) return;
        final result = await showDialog<String>(
          context: context,
          builder: (context) => AlertDialog(
        // Stays usable with the keyboard open on small screens.
        scrollable: true,
            title: Text(title),
            content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(hint),
              const SizedBox(height: 16),
              TextField(controller: c, decoration: const InputDecoration(border: OutlineInputBorder(), labelText: 'Path')),
            ]),
            actions: [
              TextButton(onPressed: () => Navigator.pop(context, ''), child: const Text('Clear')),
              TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
              TextButton(onPressed: () => Navigator.pop(context, c.text.trim()), child: const Text('OK')),
            ],
          ),
        );
        if (result != null) onChanged(result);
      },
    );
  }
}

/// A mutable copy of [rust.Settings] (the generated class is immutable).
class _Draft {
  _Draft.of(rust.Settings s)
      : deviceName = s.deviceName,
        relayMode = s.relayMode,
        relayUrls = s.relayUrls.join('\n'),
        mdns = s.mdns,
        passwords = s.passwords,
        notes = s.notes,
        contacts = s.contacts,
        calendars = s.calendars,
        notesFolder = s.notesFolder ?? '',
        kdbxPath = s.kdbxPath ?? '',
        kdbxKeyfile = s.kdbxKeyfile ?? '',
        davEnabled = s.davEnabled,
        davPort = s.davPort,
        port = s.port,
        receiveFiles = s.receiveFiles,
        filesFolder = s.filesFolder ?? '',
        exposed = [...s.exposed],
        forwards = [...s.forwards];

  String deviceName, relayMode, relayUrls, notesFolder, kdbxPath, kdbxKeyfile, filesFolder;
  bool mdns, passwords, notes, contacts, calendars, davEnabled, receiveFiles;
  int davPort, port;
  List<rust.ExposedService> exposed;
  List<rust.ForwardConfig> forwards;

  String? _opt(String s) => s.trim().isEmpty ? null : s.trim();

  rust.Settings toSettings() => rust.Settings(
        deviceName: deviceName.trim().isEmpty ? 'device' : deviceName.trim(),
        relayMode: relayMode,
        relayUrls: relayUrls.split('\n').map((u) => u.trim()).where((u) => u.isNotEmpty).toList(),
        mdns: mdns,
        passwords: passwords,
        notes: notes,
        contacts: contacts,
        calendars: calendars,
        notesFolder: _opt(notesFolder),
        kdbxPath: _opt(kdbxPath),
        kdbxKeyfile: _opt(kdbxKeyfile),
        davEnabled: davEnabled,
        davPort: davPort,
        port: port,
        receiveFiles: receiveFiles,
        filesFolder: _opt(filesFolder),
        exposed: [...exposed],
        forwards: [...forwards],
      );
}
