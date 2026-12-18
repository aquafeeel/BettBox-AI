enum AiGuardAvailability {
  unsupported,
  notInstalled,
  offline,
  timeout,
  invalidResponse,
  failed,
  online,
}

enum AiGuardLifecycle {
  unknown,
  unconfigured,
  armed,
  maintenance,
  stopping,
  disarmed,
}

enum AiGuardProtection {
  unknown,
  pending,
  monitoring,
  isolating,
  quarantined,
  globalCut,
  recovering,
  networkReadyAppHeld,
  degraded,
}

enum AiGuardAccess { unknown, systemProxy, tun, uncovered }

enum AiGuardTargetState {
  unknown,
  pending,
  checking,
  pass,
  fail,
  unverified,
  disabled,
}

/// A deliberately small projection. Raw diagnostics, URLs, IPs, configuration,
/// journal contents and user-provided names never leave the bridge.
class AiGuardTarget {
  const AiGuardTarget({
    required this.id,
    required this.name,
    required this.state,
    this.country,
  });

  final String id;
  final String name;
  final AiGuardTargetState state;
  final String? country;
}

class AiGuardSnapshot {
  const AiGuardSnapshot({
    required this.availability,
    this.daemonOnline = false,
    this.passed = false,
    this.lifecycle = AiGuardLifecycle.unknown,
    this.protection = AiGuardProtection.unknown,
    this.accessLevel = AiGuardAccess.unknown,
    this.checkedAt,
    this.targets = const [],
    this.hasError = false,
  });

  final AiGuardAvailability availability;
  final bool daemonOnline;
  final bool passed;
  final AiGuardLifecycle lifecycle;
  final AiGuardProtection protection;
  final AiGuardAccess accessLevel;
  final DateTime? checkedAt;
  final List<AiGuardTarget> targets;
  final bool hasError;

  /// Matches the CLI's snake_case envelope and camelCase target objects.
  /// Unknown state values can never produce a passing result.
  factory AiGuardSnapshot.fromCheckJson(
    Map<String, Object?> json, {
    required int exitCode,
    DateTime? now,
  }) {
    if (json['daemon_online'] is! bool || json['passed'] is! bool) {
      return const AiGuardSnapshot(
        availability: AiGuardAvailability.invalidResponse,
      );
    }
    if (json['daemon_online'] != true) {
      return const AiGuardSnapshot(availability: AiGuardAvailability.offline);
    }
    final lifecycle = _enum(json['lifecycle'], AiGuardLifecycle.values);
    final protection = _enum(json['protection'], AiGuardProtection.values);
    final access = _enum(json['access_level'], AiGuardAccess.values);
    final rawTime = json['checked_at'];
    final checkedAt = rawTime is int && rawTime > 0 && rawTime < 8640000000000
        ? DateTime.fromMillisecondsSinceEpoch(rawTime * 1000, isUtc: true)
        : null;
    final age = checkedAt == null
        ? null
        : (now ?? DateTime.now()).toUtc().difference(checkedAt);
    final fresh =
        age != null && !age.isNegative && age <= const Duration(seconds: 60);
    final version = json['version'];
    final compatible =
        version is String &&
        RegExp(r'^4\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$').hasMatch(version);
    final rawTargets = json['targets'];
    final targets = <AiGuardTarget>[];
    var validTargets = rawTargets is List && rawTargets.length <= 128;
    if (rawTargets is List && rawTargets.length <= 128) {
      for (final raw in rawTargets) {
        if (raw is! Map<String, Object?>) {
          validTargets = false;
          break;
        }
        final rawId = raw['id'];
        final knownName = _builtinNames[rawId];
        final country = raw['country'];
        targets.add(
          AiGuardTarget(
            id: knownName == null
                ? 'custom-${targets.length + 1}'
                : rawId! as String,
            name: knownName ?? '自定义目标 ${targets.length + 1}',
            state: _enum(raw['state'], AiGuardTargetState.values),
            country:
                country is String && RegExp(r'^[A-Z]{2}$').hasMatch(country)
                ? country
                : null,
          ),
        );
      }
    }
    final enabled = targets.where(
      (t) => t.state != AiGuardTargetState.disabled,
    );
    final hasError =
        json['error'] != null ||
        (json['last_error'] != null && json['last_error'] != '');
    final passed =
        exitCode == 0 &&
        json['passed'] == true &&
        lifecycle == AiGuardLifecycle.armed &&
        protection == AiGuardProtection.monitoring &&
        (access == AiGuardAccess.tun || access == AiGuardAccess.systemProxy) &&
        fresh &&
        compatible &&
        json.containsKey('tripped') &&
        json['tripped'] == null &&
        validTargets &&
        enabled.isNotEmpty &&
        enabled.every((t) => t.state == AiGuardTargetState.pass) &&
        !hasError;
    return AiGuardSnapshot(
      availability: AiGuardAvailability.online,
      daemonOnline: true,
      passed: passed,
      lifecycle: lifecycle,
      protection: protection,
      accessLevel: access,
      checkedAt: checkedAt,
      targets: List.unmodifiable(targets),
      hasError: hasError,
    );
  }
}

T _enum<T extends Enum>(Object? value, List<T> values) {
  for (final entry in values) {
    final wireName = entry.name.replaceAllMapped(
      RegExp('[A-Z]'),
      (match) => '_${match[0]!.toLowerCase()}',
    );
    if (wireName == value) return entry;
  }
  return values.first;
}

const _builtinNames = <String, String>{
  'claude': 'Claude',
  'openai': 'OpenAI',
  'gemini': 'Gemini',
  'antigravity': 'Antigravity',
};
