// Platform-specific glue: the Android foreground service, keystore and sync accounts are
// implemented in Kotlin (MainActivity.kt); Windows uses in-process equivalents; on Linux
// the app is a front end for the irohmerged daemon, which handles these itself.

import 'dart:io';
import 'dart:math';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:path_provider/path_provider.dart';

import 'src/rust/api.dart' as rust;

const _channel = MethodChannel('org.irohmerge/platform');
const _secure = FlutterSecureStorage();
const _keyName = 'irohmerge-vault-key';

class Glue {
  static bool get isAndroid => Platform.isAndroid;

  /// Linux: the app controls the irohmerged daemon instead of running irohmerge itself.
  static bool get usesDaemon => rust.usesDaemon();

  /// Where irohmerge keeps its database and keys. On Android this must match the path the
  /// foreground service uses (`filesDir/irohmerge`).
  static Future<String> dataDir() async {
    final base = await getApplicationSupportDirectory();
    return '${base.path}${Platform.pathSeparator}irohmerge';
  }

  static String defaultDeviceName() {
    if (Platform.isAndroid) return 'Android phone';
    return Platform.localHostname;
  }

  /// Starts the Android foreground service that keeps sync running in the background.
  static Future<void> startBackgroundService() async {
    if (Platform.isAndroid) await _channel.invokeMethod('startService');
  }

  // ---- remembering the vault key ----

  /// Unlock the vault, optionally remembering the key: in the Android Keystore or the
  /// Windows credential store, or (with the daemon) in the daemon's data directory.
  static Future<void> unlock(String passphrase, {required bool remember}) async {
    if (usesDaemon) {
      await rust.vaultUnlock(passphrase: passphrase, remember: remember);
      return;
    }
    await rust.vaultUnlock(passphrase: passphrase, remember: false);
    if (remember) await rememberKey(rust.vaultExportKey());
  }

  /// Keeps the vault key in the Android Keystore (or the Windows credential store) so the
  /// vault unlocks automatically, also in the background service.
  static Future<void> rememberKey(List<int> key) async {
    if (Platform.isAndroid) {
      await _channel.invokeMethod('rememberKey', {'key': Uint8List.fromList(key)});
    } else {
      await _secure.write(key: _keyName, value: _hex(key));
    }
  }

  static Future<void> forgetKey() async {
    if (usesDaemon) {
      rust.vaultForget();
    } else if (Platform.isAndroid) {
      await _channel.invokeMethod('forgetKey');
    } else {
      await _secure.delete(key: _keyName);
    }
  }

  static Future<bool> hasRememberedKey() async {
    if (usesDaemon) return rust.status().remembered;
    if (Platform.isAndroid) return await _channel.invokeMethod<bool>('hasRememberedKey') ?? false;
    return (await _secure.read(key: _keyName)) != null;
  }

  /// The remembered key (Windows only; on Android the service unlocks with it itself, the
  /// daemon too).
  static Future<List<int>?> rememberedKey() async {
    if (Platform.isAndroid || usesDaemon) return null;
    final hex = await _secure.read(key: _keyName);
    if (hex == null) return null;
    return [for (var i = 0; i + 1 < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16)];
  }

  // ---- Android: files shared from other apps ----

  /// Copies of files shared with "Share → irohmerge", to send (and delete once sent).
  static Future<List<String>> takeSharedFiles() async {
    if (!Platform.isAndroid) return [];
    return (await _channel.invokeListMethod<String>('takeSharedFiles')) ?? [];
  }

  /// Calls [onShared] when files are shared while the app runs.
  static void listenForShares(void Function() onShared) {
    if (!Platform.isAndroid) return;
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'shared') onShared();
    });
  }

  // ---- Android: storage, system contacts/calendars, battery ----

  static Future<bool> hasAllFilesAccess() async {
    if (!Platform.isAndroid) return true;
    return await _channel.invokeMethod<bool>('hasAllFilesAccess') ?? false;
  }

  static Future<void> requestAllFilesAccess() async {
    if (Platform.isAndroid) await _channel.invokeMethod('requestAllFilesAccess');
  }

  /// Default locations other apps can open (Markor/Obsidian, KeePassDX).
  static Future<String> defaultNotesFolder() async {
    if (Platform.isAndroid) return '/storage/emulated/0/Documents/Notes';
    final docs = await getApplicationDocumentsDirectory();
    return '${docs.path}${Platform.pathSeparator}Notes';
  }

  static Future<String> defaultKdbxPath() async {
    if (Platform.isAndroid) return '/storage/emulated/0/Documents/Passwords.kdbx';
    final docs = await getApplicationDocumentsDirectory();
    return '${docs.path}${Platform.pathSeparator}Passwords.kdbx';
  }

  /// Turn the Android system sync of contacts or calendars on or off. Requests the
  /// permissions first; returns whether it is on afterwards.
  static Future<bool> setSystemSync(String kind, bool enabled) async {
    if (!Platform.isAndroid) return false;
    return await _channel.invokeMethod<bool>('setSystemSync', {'kind': kind, 'enabled': enabled}) ?? false;
  }

  static Future<bool> systemSyncEnabled(String kind) async {
    if (!Platform.isAndroid) return false;
    return await _channel.invokeMethod<bool>('systemSyncEnabled', {'kind': kind}) ?? false;
  }

  static Future<bool> ignoresBatteryOptimizations() async {
    if (!Platform.isAndroid) return true;
    return await _channel.invokeMethod<bool>('ignoresBatteryOptimizations') ?? true;
  }

  static Future<void> requestIgnoreBatteryOptimizations() async {
    if (Platform.isAndroid) await _channel.invokeMethod('requestIgnoreBatteryOptimizations');
  }
}

String _hex(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

/// Files picked by the user, ready to send.
class PickedFiles {
  PickedFiles(this.paths, this.temporary);

  /// Paths of files that exist as they are.
  final List<String> paths;

  /// Copies made because the picker only gave access to the content (Android): irohmerge
  /// deletes them once sent.
  final List<String> temporary;

  bool get isEmpty => paths.isEmpty && temporary.isEmpty;
}

/// Let the user pick files to send.
Future<PickedFiles> pickFilesToSend({String title = 'Files to send'}) async {
  final files = await FilePicker.pickFiles(dialogTitle: title);
  final paths = <String>[];
  final temporary = <String>[];
  Directory? outbox;
  for (final f in files) {
    final path = f.path;
    if (path != null) {
      paths.add(path);
      continue;
    }
    // A content URI: copy it, keeping the name (the receiver sees the file name).
    outbox ??= Directory('${(await getTemporaryDirectory()).path}${Platform.pathSeparator}outbox');
    final dir = Directory('${outbox.path}${Platform.pathSeparator}'
        '${DateTime.now().microsecondsSinceEpoch}-${Random().nextInt(1 << 32)}');
    await dir.create(recursive: true);
    final copy = File('${dir.path}${Platform.pathSeparator}${f.name}');
    final sink = copy.openWrite();
    await sink.addStream(f.readAsByteStream());
    await sink.close();
    temporary.add(copy.path);
  }
  return PickedFiles(paths, temporary);
}

/// Queue picked files for a device. Returns how many files were queued.
Future<int> sendPicked(String deviceId, PickedFiles picked) async {
  var n = 0;
  if (picked.paths.isNotEmpty) {
    n += await rust.sendFiles(deviceId: deviceId, paths: picked.paths, deleteAfter: false);
  }
  if (picked.temporary.isNotEmpty) {
    n += await rust.sendFiles(deviceId: deviceId, paths: picked.temporary, deleteAfter: true);
  }
  return n;
}
