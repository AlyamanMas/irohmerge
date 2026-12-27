import 'package:material_ui/material_ui.dart';

import '../format.dart';
import '../main.dart';
import '../src/rust/api.dart' as rust;

class HomePage extends StatelessWidget {
  const HomePage({super.key, required this.onNavigate});
  final void Function(int page) onNavigate;

  @override
  Widget build(BuildContext context) {
    final state = AppScope.of(context);
    final s = state.status;
    final theme = Theme.of(context);
    if (s == null) return const Center(child: CircularProgressIndicator());
    final connected = s.peers.where((p) => p.connected).length;
    final enabled = s.collections.toSet();

    return CustomScrollView(slivers: [
      const SliverAppBar.large(title: Text('irohmerge')),
      SliverList.list(children: [
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16),
          child: Card(
            color: theme.colorScheme.primaryContainer,
            child: ListTile(
              contentPadding: const EdgeInsets.all(16),
              leading: Icon(
                connected > 0 ? Icons.cloud_done : Icons.cloud_off,
                color: theme.colorScheme.onPrimaryContainer,
                size: 36,
              ),
              title: Text(s.deviceName, style: theme.textTheme.titleLarge),
              subtitle: Text(
                s.peers.isEmpty
                    ? 'Not paired with any device yet'
                    : '$connected of ${s.peers.length} device${s.peers.length == 1 ? '' : 's'} connected',
              ),
              onTap: () => onNavigate(Pages.devices),
            ),
          ),
        ),
        if (s.peers.isEmpty)
          Padding(
            padding: const EdgeInsets.all(16),
            child: FilledButton.icon(
              icon: const Icon(Icons.add_link),
              label: const Text('Pair a device'),
              onPressed: () => onNavigate(Pages.devices),
            ),
          ),
        for (final w in s.warnings)
          Card(
            margin: const EdgeInsets.fromLTRB(16, 8, 16, 0),
            color: theme.colorScheme.errorContainer,
            child: ListTile(
              leading: Icon(Icons.warning_amber, color: theme.colorScheme.onErrorContainer),
              title: Text(w, style: TextStyle(color: theme.colorScheme.onErrorContainer)),
              onTap: () => onNavigate(Pages.settings),
            ),
          ),
        const SizedBox(height: 8),
        _Collection(
          icon: Icons.key,
          title: 'Passwords',
          enabled: enabled.contains('passwords'),
          subtitle: switch (s.vault) {
            rust.VaultState.notSetUp => 'Not set up',
            rust.VaultState.locked => 'Locked: not syncing until unlocked',
            rust.VaultState.unlocked => 'Unlocked and syncing',
          },
          onTap: () => onNavigate(Pages.passwords),
        ),
        _Collection(
          icon: Icons.notes,
          title: 'Notes',
          enabled: enabled.contains('notes'),
          subtitle: '${s.notes} note${s.notes == 1 ? '' : 's'}',
          onTap: () => onNavigate(Pages.settings),
        ),
        _Collection(
          icon: Icons.contacts,
          title: 'Contacts',
          enabled: enabled.contains('contacts'),
          subtitle: '${s.contacts} contact${s.contacts == 1 ? '' : 's'}',
          onTap: () => onNavigate(Pages.settings),
        ),
        _Collection(
          icon: Icons.event,
          title: 'Calendars',
          enabled: enabled.contains('calendars'),
          subtitle: '${s.calendarItems} event${s.calendarItems == 1 ? '' : 's'} and tasks',
          onTap: () => onNavigate(Pages.settings),
        ),
        const Divider(),
        _Collection(
          icon: Icons.swap_vert,
          title: 'Files and ports',
          enabled: true,
          subtitle: _transfersSummary(s),
          onTap: () => onNavigate(Pages.transfers),
        ),
        const SizedBox(height: 24),
      ]),
    ]);
  }
}

String _transfersSummary(rust.StatusView s) {
  final active = s.transfers.where((t) => t.state == 'active' || t.state == 'queued').length;
  final parts = [
    if (active > 0) '${plural(active, 'transfer')} in progress',
    if (s.forwards.isNotEmpty) plural(s.forwards.length, 'port forward'),
    if (s.exposed.isNotEmpty) '${plural(s.exposed.length, 'service')} exposed',
  ];
  return parts.isEmpty ? 'Send files to your devices, forward ports' : parts.join(' · ');
}

class _Collection extends StatelessWidget {
  const _Collection({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.enabled,
    required this.onTap,
  });
  final IconData icon;
  final String title;
  final String subtitle;
  final bool enabled;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return ListTile(
      leading: Icon(icon),
      title: Text(title),
      subtitle: Text(enabled ? subtitle : 'Not synced on this device'),
      enabled: enabled,
      trailing: const Icon(Icons.chevron_right),
      onTap: onTap,
    );
  }
}
