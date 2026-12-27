// Small text helpers shared by the pages.

String formatBytes(num n) {
  if (n < 1024) return '${n.toInt()} B';
  if (n < 1024 * 1024) return '${(n / 1024).toStringAsFixed(1)} KB';
  if (n < 1024 * 1024 * 1024) return '${(n / (1024 * 1024)).toStringAsFixed(1)} MB';
  return '${(n / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
}

/// "just now", "5 min ago", "3 h ago", "yesterday", or a date.
String formatAgo(int? ms) {
  if (ms == null) return 'never';
  final t = DateTime.fromMillisecondsSinceEpoch(ms);
  final d = DateTime.now().difference(t);
  if (d.inSeconds < 60) return 'just now';
  if (d.inMinutes < 60) return '${d.inMinutes} min ago';
  if (d.inHours < 24) return '${d.inHours} h ago';
  if (d.inDays == 1) return 'yesterday';
  if (d.inDays < 7) return '${d.inDays} days ago';
  return '${t.year}-${_two(t.month)}-${_two(t.day)}';
}

/// "for 5 min", "for 2 h".
String formatSince(int? ms) {
  if (ms == null) return '';
  final d = DateTime.now().difference(DateTime.fromMillisecondsSinceEpoch(ms));
  if (d.inMinutes < 1) return 'for less than a minute';
  if (d.inHours < 1) return 'for ${d.inMinutes} min';
  if (d.inDays < 1) return 'for ${d.inHours} h';
  return 'for ${d.inDays} days';
}

String _two(int v) => v.toString().padLeft(2, '0');

String plural(int n, String one, [String? many]) => '$n ${n == 1 ? one : (many ?? '${one}s')}';
