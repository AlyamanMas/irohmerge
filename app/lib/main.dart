import 'package:dynamic_color/dynamic_color.dart';
import 'package:material_ui/material_ui.dart';

import 'pages/devices.dart';
import 'pages/home.dart';
import 'pages/passwords.dart';
import 'pages/settings.dart';
import 'pages/transfers.dart';
import 'platform.dart';
import 'src/rust/frb_generated.dart';
import 'state.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await RustLib.init();
  final state = AppState();
  runApp(IrohmergeApp(state: state));
  await state.init();
}

/// Makes the [AppState] available to all pages.
class AppScope extends InheritedNotifier<AppState> {
  const AppScope({super.key, required AppState state, required super.child}) : super(notifier: state);

  static AppState of(BuildContext context) => context.dependOnInheritedWidgetOfExactType<AppScope>()!.notifier!;
}

class IrohmergeApp extends StatelessWidget {
  const IrohmergeApp({super.key, required this.state});
  final AppState state;

  static const _seed = Color(0xFF3F6CC4);

  @override
  Widget build(BuildContext context) {
    // Material You: use the wallpaper colours where the platform provides them.
    return DynamicColorBuilder(builder: (light, dark) {
      ThemeData theme(ColorScheme? dynamicScheme, Brightness b) => ThemeData(
            useMaterial3: true,
            colorScheme: dynamicScheme ?? ColorScheme.fromSeed(seedColor: _seed, brightness: b),
          );
      return AppScope(
        state: state,
        child: MaterialApp(
          title: 'irohmerge',
          theme: theme(light, Brightness.light),
          darkTheme: theme(dark, Brightness.dark),
          home: const Shell(),
        ),
      );
    });
  }
}

/// Indices of the main pages.
abstract final class Pages {
  static const overview = 0, devices = 1, transfers = 2, passwords = 3, settings = 4;
}

class Shell extends StatefulWidget {
  const Shell({super.key});

  @override
  State<Shell> createState() => _ShellState();
}

class _ShellState extends State<Shell> {
  int _index = 0;

  @override
  void initState() {
    super.initState();
    // Android: files shared from other apps ("Share → irohmerge").
    Glue.listenForShares(_sendShared);
    WidgetsBinding.instance.addPostFrameCallback((_) => _sendShared());
  }

  Future<void> _sendShared() async {
    final files = await Glue.takeSharedFiles();
    if (files.isEmpty || !mounted) return;
    final state = AppScope.of(context);
    // Wait until irohmerge runs.
    for (var i = 0; i < 100 && state.status == null && mounted; i++) {
      await Future.delayed(const Duration(milliseconds: 200));
    }
    if (!mounted) return;
    if (state.status?.peers.isEmpty ?? true) {
      ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Pair a device first to send files to it.')));
      return;
    }
    setState(() => _index = Pages.transfers);
    await sendFilesFlow(context, files: PickedFiles([], files));
  }

  static const _destinations = [
    (icon: Icons.sync_outlined, selected: Icons.sync, label: 'Overview'),
    (icon: Icons.devices_outlined, selected: Icons.devices, label: 'Devices'),
    (icon: Icons.swap_vert_outlined, selected: Icons.swap_vert, label: 'Transfers'),
    (icon: Icons.key_outlined, selected: Icons.key, label: 'Passwords'),
    (icon: Icons.settings_outlined, selected: Icons.settings, label: 'Settings'),
  ];

  @override
  Widget build(BuildContext context) {
    final state = AppScope.of(context);
    final pages = [
      HomePage(onNavigate: (i) => setState(() => _index = i)),
      const DevicesPage(),
      const TransfersPage(),
      const PasswordsPage(),
      const SettingsPage(),
    ];
    final body = state.starting && state.status == null
        ? const Center(child: CircularProgressIndicator())
        : state.startError != null && state.status == null
            ? _StartError(message: state.startError!, onRetry: state.start)
            : pages[_index];

    // A navigation rail on wide windows (desktop), a bottom bar on phones.
    final wide = MediaQuery.sizeOf(context).width >= 720;
    if (wide) {
      return Scaffold(
        body: Row(children: [
          NavigationRail(
            selectedIndex: _index,
            onDestinationSelected: (i) => setState(() => _index = i),
            labelType: NavigationRailLabelType.all,
            destinations: [
              for (final d in _destinations)
                NavigationRailDestination(icon: Icon(d.icon), selectedIcon: Icon(d.selected), label: Text(d.label)),
            ],
          ),
          const VerticalDivider(width: 1),
          Expanded(child: body),
        ]),
      );
    }
    return Scaffold(
      body: body,
      bottomNavigationBar: NavigationBar(
        selectedIndex: _index,
        onDestinationSelected: (i) => setState(() => _index = i),
        destinations: [
          for (final d in _destinations)
            NavigationDestination(icon: Icon(d.icon), selectedIcon: Icon(d.selected), label: d.label),
        ],
      ),
    );
  }
}

class _StartError extends StatelessWidget {
  const _StartError({required this.message, required this.onRetry});
  final String message;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          Icon(Icons.error_outline, size: 48, color: Theme.of(context).colorScheme.error),
          const SizedBox(height: 16),
          Text(Glue.usesDaemon ? 'Not connected to irohmerged' : 'irohmerge could not start',
              style: Theme.of(context).textTheme.titleLarge),
          const SizedBox(height: 8),
          Text(message, textAlign: TextAlign.center),
          const SizedBox(height: 16),
          FilledButton(onPressed: onRetry, child: const Text('Try again')),
        ]),
      ),
    );
  }
}
