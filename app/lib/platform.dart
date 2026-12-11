// Platform-specific glue: the Android foreground service, keystore and sync accounts are
// implemented in Kotlin (MainActivity.kt); Windows uses in-process equivalents.

import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:path_provider/path_provider.dart';

const _channel = MethodChannel('org.irohmerge/platform');
const _secure = FlutterSecureStorage();
const _keyName = 'irohmerge-vault-key';

class Glue {
  static bool get isAndroid => Platform.isAndroid;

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
    if (Platform.isAndroid) {
      await _channel.invokeMethod('forgetKey');
    } else {
      await _secure.delete(key: _keyName);
    }
  }

  static Future<bool> hasRememberedKey() async {
    if (Platform.isAndroid) return await _channel.invokeMethod<bool>('hasRememberedKey') ?? false;
    return (await _secure.read(key: _keyName)) != null;
  }

  /// The remembered key (Windows only; on Android the service unlocks with it itself).
  static Future<List<int>?> rememberedKey() async {
    if (Platform.isAndroid) return null;
    final hex = await _secure.read(key: _keyName);
    if (hex == null) return null;
    return [for (var i = 0; i + 1 < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16)];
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
