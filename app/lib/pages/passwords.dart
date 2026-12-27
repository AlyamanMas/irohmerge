import 'package:material_ui/material_ui.dart';

import '../main.dart';
import '../platform.dart';
import '../src/rust/api.dart' as rust;
import '../state.dart';

void _snack(BuildContext context, String text) =>
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));

class PasswordsPage extends StatefulWidget {
  const PasswordsPage({super.key});

  @override
  State<PasswordsPage> createState() => _PasswordsPageState();
}

class _PasswordsPageState extends State<PasswordsPage> {
  String _filter = '';

  @override
  Widget build(BuildContext context) {
    final state = AppScope.of(context);
    final s = state.status;
    if (s == null) return const Center(child: CircularProgressIndicator());
    if (!s.collections.contains('passwords')) {
      return const _Message(
        icon: Icons.key_off,
        text: 'Passwords are not synced on this device. Turn them on in Settings.',
      );
    }
    return switch (s.vault) {
      rust.VaultState.notSetUp => const _Setup(),
      rust.VaultState.locked => const _Unlock(),
      rust.VaultState.unlocked => _Unlocked(
          status: s,
          filter: _filter,
          onFilter: (f) => setState(() => _filter = f),
        ),
    };
  }
}

class _Message extends StatelessWidget {
  const _Message({required this.icon, required this.text});
  final IconData icon;
  final String text;

  @override
  Widget build(BuildContext context) => Center(
        child: Padding(
          padding: const EdgeInsets.all(32),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Icon(icon, size: 48),
            const SizedBox(height: 16),
            Text(text, textAlign: TextAlign.center),
          ]),
        ),
      );
}

class _PassField extends StatefulWidget {
  const _PassField({required this.controller, required this.label, this.onSubmitted});
  final TextEditingController controller;
  final String label;
  final VoidCallback? onSubmitted;

  @override
  State<_PassField> createState() => _PassFieldState();
}

class _PassFieldState extends State<_PassField> {
  bool _visible = false;

  @override
  Widget build(BuildContext context) => TextField(
        controller: widget.controller,
        obscureText: !_visible,
        autocorrect: false,
        enableSuggestions: false,
        onSubmitted: (_) => widget.onSubmitted?.call(),
        decoration: InputDecoration(
          border: const OutlineInputBorder(),
          labelText: widget.label,
          suffixIcon: IconButton(
            icon: Icon(_visible ? Icons.visibility_off : Icons.visibility),
            onPressed: () => setState(() => _visible = !_visible),
          ),
        ),
      );
}

class _Setup extends StatefulWidget {
  const _Setup();

  @override
  State<_Setup> createState() => _SetupState();
}

class _SetupState extends State<_Setup> {
  final _a = TextEditingController();
  final _b = TextEditingController();
  bool _busy = false;

  Future<void> _submit() async {
    if (_a.text.length < 8) return _snack(context, 'Use at least 8 characters.');
    if (_a.text != _b.text) return _snack(context, 'The passphrases don\'t match.');
    setState(() => _busy = true);
    try {
      await rust.vaultSetup(passphrase: _a.text);
      if (mounted) AppScope.of(context).refresh();
    } catch (e) {
      if (mounted) _snack(context, errorText(e));
    }
    if (mounted) setState(() => _busy = false);
  }

  @override
  Widget build(BuildContext context) {
    return ListView(padding: const EdgeInsets.all(24), children: [
      Text('Set up the password vault', style: Theme.of(context).textTheme.headlineSmall),
      const SizedBox(height: 12),
      const Text(
        'Choose a passphrase for this device. It protects the passwords stored here and is never '
        'sent anywhere; each device has its own.',
      ),
      const SizedBox(height: 24),
      _PassField(controller: _a, label: 'New passphrase'),
      const SizedBox(height: 12),
      _PassField(controller: _b, label: 'Repeat passphrase', onSubmitted: _submit),
      const SizedBox(height: 24),
      FilledButton(
        onPressed: _busy ? null : _submit,
        child: _busy ? const SizedBox.square(dimension: 20, child: CircularProgressIndicator()) : const Text('Set up'),
      ),
    ]);
  }
}

class _Unlock extends StatefulWidget {
  const _Unlock();

  @override
  State<_Unlock> createState() => _UnlockState();
}

class _UnlockState extends State<_Unlock> {
  final _pass = TextEditingController();
  bool _remember = false;
  bool _busy = false;

  Future<void> _submit() async {
    setState(() => _busy = true);
    try {
      await Glue.unlock(_pass.text, remember: _remember);
      if (mounted) AppScope.of(context).refresh();
    } catch (e) {
      if (mounted) _snack(context, errorText(e));
    }
    if (mounted) setState(() => _busy = false);
  }

  @override
  Widget build(BuildContext context) {
    return ListView(padding: const EdgeInsets.all(24), children: [
      const Icon(Icons.lock, size: 48),
      const SizedBox(height: 16),
      Text('Passwords are locked', textAlign: TextAlign.center, style: Theme.of(context).textTheme.headlineSmall),
      const SizedBox(height: 8),
      const Text('While locked, passwords are neither readable nor synced on this device.',
          textAlign: TextAlign.center),
      const SizedBox(height: 24),
      _PassField(controller: _pass, label: 'Vault passphrase', onSubmitted: _submit),
      CheckboxListTile(
        value: _remember,
        onChanged: (v) => setState(() => _remember = v ?? false),
        title: const Text('Stay unlocked'),
        subtitle: Text(Glue.isAndroid
            ? 'Keeps the key in the Android Keystore, so sync works in the background after restarts.'
            : Glue.usesDaemon
                ? 'Keeps the key in the daemon\'s data directory, so it unlocks after restarts. '
                    'Anyone who can read that directory can read your passwords.'
                : 'Keeps the key in the system credential store.'),
        contentPadding: EdgeInsets.zero,
      ),
      const SizedBox(height: 12),
      FilledButton(
        onPressed: _busy ? null : _submit,
        child: _busy ? const SizedBox.square(dimension: 20, child: CircularProgressIndicator()) : const Text('Unlock'),
      ),
    ]);
  }
}

class _Unlocked extends StatelessWidget {
  const _Unlocked({required this.status, required this.filter, required this.onFilter});
  final rust.StatusView status;
  final String filter;
  final ValueChanged<String> onFilter;

  @override
  Widget build(BuildContext context) {
    final state = AppScope.of(context);
    final settings = state.settings;
    List<rust.PasswordView> items;
    try {
      items = rust.listPasswords();
    } catch (e) {
      items = [];
    }
    final f = filter.toLowerCase();
    final shown = items
        .where((i) => f.isEmpty || i.title.toLowerCase().contains(f) || i.username.toLowerCase().contains(f))
        .toList();

    return CustomScrollView(slivers: [
      SliverAppBar.large(
        title: const Text('Passwords'),
        actions: [
          PopupMenuButton<String>(
            onSelected: (v) async {
              switch (v) {
                case 'lock':
                  await Glue.forgetKey();
                  rust.vaultLock();
                  state.refresh();
                case 'kdbx':
                  await _kdbxPassword(context);
                case 'passphrase':
                  await _changePassphrase(context);
              }
            },
            itemBuilder: (_) => const [
              PopupMenuItem(value: 'lock', child: Text('Lock')),
              PopupMenuItem(value: 'kdbx', child: Text('KeePass file password')),
              PopupMenuItem(value: 'passphrase', child: Text('Change vault passphrase')),
            ],
          ),
        ],
      ),
      SliverList.list(children: [
        if (settings.kdbxPath == null || settings.kdbxPath!.isEmpty)
          _Banner(
            text: 'To view and edit passwords, choose a KeePass file in Settings and open it with '
                'KeePassDX or KeePassXC.',
          )
        else if (!status.hasKdbxPassword)
          _Banner(
            text: 'Set the master password of ${settings.kdbxPath} so irohmerge can keep it in sync.',
            action: TextButton(onPressed: () => _kdbxPassword(context), child: const Text('Set password')),
          )
        else
          ListTile(
            leading: const Icon(Icons.description),
            title: const Text('Synced with'),
            subtitle: Text(settings.kdbxPath!),
          ),
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
          child: SearchBar(
            hintText: 'Search',
            leading: const Icon(Icons.search),
            onChanged: onFilter,
          ),
        ),
        if (shown.isEmpty)
          const Padding(padding: EdgeInsets.all(32), child: Text('No entries', textAlign: TextAlign.center)),
        for (final i in shown)
          ListTile(
            leading: const Icon(Icons.vpn_key_outlined),
            title: Text(i.title.isEmpty ? '(untitled)' : i.title),
            subtitle: Text([if (i.group.isNotEmpty) i.group, if (i.username.isNotEmpty) i.username].join(' · ')),
            trailing: i.history > 0 ? Chip(label: Text('${i.history}'), avatar: const Icon(Icons.history, size: 16)) : null,
            onTap: () => Navigator.of(context).push(MaterialPageRoute(builder: (_) => HistoryPage(entry: i))),
          ),
        const SizedBox(height: 24),
      ]),
    ]);
  }

  Future<void> _kdbxPassword(BuildContext context) async {
    final c = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        // Stays usable with the keyboard open on small screens.
        scrollable: true,
        title: const Text('KeePass file password'),
        content: Column(mainAxisSize: MainAxisSize.min, children: [
          const Text('The master password of the KeePass file. It is stored encrypted in the vault on this device.'),
          const SizedBox(height: 16),
          _PassField(controller: c, label: 'Master password'),
        ]),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
          TextButton(onPressed: () => Navigator.pop(context, true), child: const Text('Save')),
        ],
      ),
    );
    if (ok != true) return;
    try {
      await rust.setKdbxPassword(password: c.text);
      if (context.mounted) _snack(context, 'Saved. The KeePass file is in sync.');
    } catch (e) {
      if (context.mounted) _snack(context, errorText(e));
    }
    if (context.mounted) AppScope.of(context).refresh();
  }

  Future<void> _changePassphrase(BuildContext context) async {
    final old = TextEditingController();
    final a = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        // Stays usable with the keyboard open on small screens.
        scrollable: true,
        title: const Text('Change vault passphrase'),
        content: Column(mainAxisSize: MainAxisSize.min, children: [
          _PassField(controller: old, label: 'Current passphrase'),
          const SizedBox(height: 12),
          _PassField(controller: a, label: 'New passphrase'),
        ]),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
          TextButton(onPressed: () => Navigator.pop(context, true), child: const Text('Change')),
        ],
      ),
    );
    if (ok != true) return;
    if (a.text.length < 8) {
      if (context.mounted) _snack(context, 'Use at least 8 characters.');
      return;
    }
    try {
      await rust.vaultChangePassphrase(old: old.text, newPassphrase: a.text);
      if (context.mounted) _snack(context, 'Passphrase changed.');
    } catch (e) {
      if (context.mounted) _snack(context, errorText(e));
    }
  }
}

class _Banner extends StatelessWidget {
  const _Banner({required this.text, this.action});
  final String text;
  final Widget? action;

  @override
  Widget build(BuildContext context) => Card(
        margin: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
        color: Theme.of(context).colorScheme.secondaryContainer,
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Row(children: [
            const Icon(Icons.info_outline),
            const SizedBox(width: 16),
            Expanded(child: Text(text)),
            if (action != null) action!,
          ]),
        ),
      );
}

/// The history of one entry, like KeePassXC's history tab, with deletion.
class HistoryPage extends StatefulWidget {
  const HistoryPage({super.key, required this.entry});
  final rust.PasswordView entry;

  @override
  State<HistoryPage> createState() => _HistoryPageState();
}

class _HistoryPageState extends State<HistoryPage> {
  bool _reveal = false;
  final Set<String> _selected = {};

  @override
  Widget build(BuildContext context) {
    List<rust.HistoryView> history;
    String? error;
    try {
      history = rust.history(entryId: widget.entry.id, reveal: _reveal);
    } catch (e) {
      history = [];
      error = errorText(e);
    }
    final selecting = _selected.isNotEmpty;
    return Scaffold(
      appBar: AppBar(
        title: Text(selecting ? '${_selected.length} selected' : 'History of ${widget.entry.title}'),
        leading: selecting ? IconButton(icon: const Icon(Icons.close), onPressed: () => setState(_selected.clear)) : null,
        actions: [
          if (selecting)
            IconButton(
              tooltip: 'Delete selected',
              icon: const Icon(Icons.delete),
              onPressed: () => _delete(_selected.toList()),
            )
          else ...[
            IconButton(
              tooltip: _reveal ? 'Hide values' : 'Show values',
              icon: Icon(_reveal ? Icons.visibility_off : Icons.visibility),
              onPressed: () => setState(() => _reveal = !_reveal),
            ),
            if (history.isNotEmpty)
              IconButton(
                tooltip: 'Delete all history',
                icon: const Icon(Icons.delete_sweep),
                onPressed: () => _delete([]),
              ),
          ],
        ],
      ),
      body: error != null
          ? Center(child: Text(error))
          : history.isEmpty
              ? const _Message(icon: Icons.history, text: 'No history for this entry.')
              : ListView(children: [
                  const Padding(
                    padding: EdgeInsets.fromLTRB(16, 12, 16, 4),
                    child: Text('Previous versions, newest first. Long-press to select versions to delete.'),
                  ),
                  for (final h in history)
                    Card(
                      margin: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
                      child: ListTile(
                        selected: _selected.contains(h.id),
                        onLongPress: () => setState(() => _toggle(h.id)),
                        onTap: selecting ? () => setState(() => _toggle(h.id)) : null,
                        leading: Icon(_selected.contains(h.id) ? Icons.check_circle : Icons.history),
                        title: Text(_formatTime(h.timeMs)),
                        subtitle: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                          Text(h.changed.isEmpty ? 'Same as the current version' : 'Differs in ${h.changed.join(', ')}'),
                          for (final v in h.values)
                            Text('${v.name}: ${v.value}', style: const TextStyle(fontFamily: 'monospace')),
                          if (h.unreadable.isNotEmpty)
                            Text('Not readable: ${h.unreadable.join(', ')}',
                                style: TextStyle(color: Theme.of(context).colorScheme.error)),
                        ]),
                      ),
                    ),
                ]),
    );
  }

  void _toggle(String id) => _selected.contains(id) ? _selected.remove(id) : _selected.add(id);

  Future<void> _delete(List<String> ids) async {
    final all = ids.isEmpty;
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        // Stays usable with the keyboard open on small screens.
        scrollable: true,
        title: Text(all ? 'Delete all history?' : 'Delete ${ids.length} version${ids.length == 1 ? '' : 's'}?'),
        content: const Text(
          'The values are erased on all your devices and can\'t be recovered. The current version stays.',
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
          TextButton(onPressed: () => Navigator.pop(context, true), child: const Text('Delete')),
        ],
      ),
    );
    if (ok != true) return;
    try {
      final n = rust.deleteHistory(entryId: widget.entry.id, ids: ids);
      if (mounted) _snack(context, 'Deleted $n version${n == 1 ? '' : 's'}.');
    } catch (e) {
      if (mounted) _snack(context, errorText(e));
    }
    setState(_selected.clear);
  }
}

String _formatTime(int ms) {
  final t = DateTime.fromMillisecondsSinceEpoch(ms);
  String two(int n) => n.toString().padLeft(2, '0');
  return '${t.year}-${two(t.month)}-${two(t.day)} ${two(t.hour)}:${two(t.minute)}';
}
