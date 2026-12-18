//! Pure namespace checks. These tests do not install services or touch firewall state.
use cg_daemon::{ipc_pipe, journal, service_win};
use cg_platform::{egress_win, firewall_com, leak_shield_win, notify_win};

#[test]
fn bettbox_backend_resources_are_distinct_from_legacy_claudeguard() {
    assert_eq!(service_win::SERVICE_NAME, "BettBoxAIGuardService");
    assert_eq!(cg_protocol::DEFAULT_PIPE_NAME, r"\\.\pipe\BettBoxAIGuardV1");
    assert_eq!(
        ipc_pipe::normalize_pipe_name(""),
        cg_protocol::DEFAULT_PIPE_NAME
    );
    assert_eq!(firewall_com::CG_RULE_PREFIX, "BettBoxAI-Guard");
    assert_eq!(
        leak_shield_win::SHIELD_RULE_PREFIX,
        "BettBoxAI-Guard-Shield-"
    );
    assert_eq!(
        egress_win::STRICT_EGRESS_RULE_PREFIX,
        "BettBoxAI-StrictEgress-"
    );
    assert_eq!(notify_win::AUMID, "BettBoxAI-Guard");
    assert!(!journal::is_managed_firewall_rule(
        "ClaudeGuard Block Out (claude)"
    ));
    assert!(!journal::is_managed_firewall_rule(
        "ClaudeGuard-Shield-QUIC-claude-0"
    ));
    assert!(journal::is_managed_firewall_rule(
        "BettBoxAI-Guard Block Out (claude)"
    ));
    assert!(journal::is_managed_firewall_rule(
        "BettBoxAI-Guard-Shield-QUIC-claude-0"
    ));
}

#[test]
fn default_stop_and_shutdown_preserve_enforcement() {
    assert_eq!(
        service_win::StopBehavior::default(),
        service_win::StopBehavior::PreserveFailClosed
    );
    let policy = service_win::ShutdownPolicy::default();
    assert_eq!(
        service_win::plan_shutdown_action(1, policy),
        Some(service_win::StopBehavior::PreserveFailClosed)
    );
    assert_eq!(
        service_win::plan_shutdown_action(5, policy),
        Some(service_win::StopBehavior::PreserveFailClosed)
    );
}

#[test]
fn explicit_recovery_paths_remain_explicit() {
    let policy = service_win::ShutdownPolicy {
        on_stop: service_win::StopBehavior::RunFlowBCleanup,
        on_shutdown: service_win::StopBehavior::PreserveFailClosed,
    };
    assert_eq!(
        service_win::plan_shutdown_action(1, policy),
        Some(service_win::StopBehavior::RunFlowBCleanup)
    );
}
