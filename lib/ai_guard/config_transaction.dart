import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';

/// An immutable candidate. Credentials are intentionally omitted from toString.
/// The service must independently validate the candidate before any mutation.
final class GuardedConfigRequest {
  GuardedConfigRequest._(
    this.id,
    this.candidateJson,
    this.expectedIp,
    this.digest,
  );

  factory GuardedConfigRequest({
    required Map<String, Object?> candidate,
    required String expectedIp,
  }) {
    final ip = InternetAddress.tryParse(expectedIp);
    if (ip == null || expectedIp.contains('%')) {
      throw const FormatException('Expected egress must be an IP address');
    }
    final String encoded;
    try {
      encoded = jsonEncode(candidate);
    } catch (_) {
      throw const FormatException('Invalid configuration candidate');
    }
    final random = Random.secure();
    final id = List.generate(
      32,
      (_) => random.nextInt(256),
    ).map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
    final normalizedIp = ip.address;
    final digest = sha256
        .convert(utf8.encode(jsonEncode([encoded, normalizedIp])))
        .toString();
    return GuardedConfigRequest._(id, encoded, normalizedIp, digest);
  }

  final String id;
  final String candidateJson;
  final String expectedIp;
  final String digest;

  @override
  String toString() => 'GuardedConfigRequest(<redacted>)';
}

enum GuardedConfigPhase { blocked, applied, committed }

/// A receipt belongs to one service boot and one configuration generation.
final class GuardedConfigReceipt {
  const GuardedConfigReceipt({
    required this.requestId,
    required this.digest,
    required this.serviceBootId,
    required this.generation,
    required this.phase,
  });

  final String requestId;
  final String digest;
  final String serviceBootId;
  final int generation;
  final GuardedConfigPhase phase;
}

final class GuardedConfigHoldReceipt {
  const GuardedConfigHoldReceipt({
    required this.requestId,
    required this.serviceBootId,
    required this.cancelled,
    required this.blocked,
  });

  final String requestId;
  final String serviceBootId;
  final bool cancelled;
  final bool blocked;
}

/// No production adapter is installed yet. Implementations must run in the
/// independent service, serialize ALL core mutations and persist the pending
/// transaction before confirming OS blocking. UI process lifetime is irrelevant.
///
/// apply runs inside that authority, never as a caller-provided UI callback.
/// verifyAndCommit must verify the effective core config, the expected egress,
/// OS enforcement and existing connections, then commit under the same lock.
/// A timeout, crash, service restart or stale generation must leave apps blocked.
/// Recovery at service startup must process an unfinished journal before traffic.
/// Each operation must have a service-enforced deadline. A Dart Future timeout
/// alone cannot cancel a pending native side effect and is insufficient here.
abstract interface class GuardedConfigBackend {
  Future<GuardedConfigReceipt> beginBlocked(GuardedConfigRequest request);
  Future<GuardedConfigReceipt> apply(GuardedConfigReceipt blocked);
  Future<GuardedConfigReceipt> verifyAndCommit(GuardedConfigReceipt applied);

  /// Cancels this request, invalidates late work and confirms persistent blocking.
  /// This must be idempotent, including when beginBlocked's response was lost.
  Future<GuardedConfigHoldReceipt> cancelAndKeepBlocked(String requestId);
}

enum GuardedConfigOutcome { committed, held, unknown, busy }

/// Orchestrates a future service adapter. This is not an OS enforcement engine
/// and is deliberately not wired to the settings draft or the existing runtime.
final class GuardedConfigCoordinator {
  GuardedConfigCoordinator(this._backend);

  final GuardedConfigBackend _backend;
  bool _busy = false;
  bool _uncertain = false;

  Future<GuardedConfigOutcome> apply(GuardedConfigRequest request) async {
    if (_busy) return GuardedConfigOutcome.busy;
    if (_uncertain) return GuardedConfigOutcome.unknown;
    _busy = true;
    try {
      final blocked = await _backend.beginBlocked(request);
      _check(request, blocked, GuardedConfigPhase.blocked);
      final applied = await _backend.apply(blocked);
      _check(request, applied, GuardedConfigPhase.applied, previous: blocked);
      final committed = await _backend.verifyAndCommit(applied);
      _check(
        request,
        committed,
        GuardedConfigPhase.committed,
        previous: applied,
      );
      return GuardedConfigOutcome.committed;
    } catch (_) {
      // Never expose raw service errors, which may contain credentials.
      try {
        final held = await _backend.cancelAndKeepBlocked(request.id);
        if (held.requestId == request.id &&
            held.serviceBootId.isNotEmpty &&
            held.cancelled &&
            held.blocked) {
          return GuardedConfigOutcome.held;
        }
      } catch (_) {
        // A lost cancellation response cannot be treated as a held state.
      }
      _uncertain = true;
      return GuardedConfigOutcome.unknown;
    } finally {
      _busy = false;
    }
  }

  void _check(
    GuardedConfigRequest request,
    GuardedConfigReceipt receipt,
    GuardedConfigPhase phase, {
    GuardedConfigReceipt? previous,
  }) {
    if (receipt.requestId != request.id ||
        receipt.digest != request.digest ||
        receipt.phase != phase ||
        receipt.serviceBootId.isEmpty ||
        receipt.generation <= 0 ||
        (previous != null &&
            (receipt.serviceBootId != previous.serviceBootId ||
                receipt.generation != previous.generation))) {
      throw const FormatException('Invalid configuration transaction receipt');
    }
  }
}
