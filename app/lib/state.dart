// App-wide state: starts irohmerge and keeps the status fresh for the UI.

import 'dart:async';

import 'package:flutter/foundation.dart';

import 'platform.dart';
import 'src/rust/api.dart' as rust;

class AppState extends ChangeNotifier {
  late final String dataDir;
  rust.StatusView? status;
  String? startError;
  bool starting = true;
  bool _disposed = false;

  Future<void> init() async {
    dataDir = await Glue.dataDir();
    await start();
    unawaited(_watch());
    // Connections change without data changes; refresh periodically as well.
    Timer.periodic(const Duration(seconds: 3), (t) {
      if (_disposed) {
        t.cancel();
      } else {
        refresh();
      }
    });
  }

  Future<void> start() async {
    starting = true;
    notifyListeners();
    try {
      await Glue.startBackgroundService();
      await rust.start(dataDir: dataDir, defaultName: Glue.defaultDeviceName());
      // On Windows the remembered key lives in the credential store; unlock with it.
      final key = await Glue.rememberedKey();
      if (key != null) {
        try {
          rust.vaultUnlockWithKey(key: key);
        } catch (e) {
          // Only a key that isn't this vault's is dropped, not one that hit a passing error.
          if (e.toString().contains('wrong passphrase')) await Glue.forgetKey();
        }
      }
      startError = null;
    } catch (e) {
      startError = Glue.usesDaemon ? _daemonError(e) : errorText(e);
    }
    starting = false;
    refresh();
  }

  Future<void> _watch() async {
    while (!_disposed) {
      try {
        await rust.waitForChange(timeoutMs: 30000);
      } catch (_) {
        await Future.delayed(const Duration(seconds: 2));
      }
      refresh();
    }
  }

  void refresh() {
    if (_disposed) return;
    try {
      status = rust.status();
      if (Glue.usesDaemon) startError = null;
    } catch (e) {
      status = null;
      // The daemon stopped: say so instead of waiting forever.
      if (Glue.usesDaemon && !starting) startError = _daemonError(e);
    }
    notifyListeners();
  }

  String _daemonError(Object e) =>
      'Can\'t reach the irohmerge daemon at ${rust.daemonSocket()}.\n\n'
      'Start it with "systemctl --user start irohmerged" or by running irohmerged '
      '(on NixOS: services.irohmerge.enable).\n\n${errorText(e)}';

  rust.SettingsPage get settingsPage => rust.loadSettings();

  rust.Settings get settings => settingsPage.settings;

  /// Increases whenever settings are applied, so pages showing them can reload.
  int settingsVersion = 0;

  Future<void> applySettings(rust.Settings s) async {
    await rust.applySettings(settings: s);
    settingsVersion++;
    refresh();
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }
}

/// A readable message for errors coming from Rust (anyhow) or elsewhere.
String errorText(Object e) {
  final s = e.toString();
  const prefix = 'AnyhowException(';
  if (s.startsWith(prefix) && s.endsWith(')')) {
    return s.substring(prefix.length, s.length - 1).split('\n\nStack backtrace').first.trim();
  }
  return s;
}
