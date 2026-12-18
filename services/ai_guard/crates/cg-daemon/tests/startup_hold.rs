//! Startup inspection and admission tests with inert platform dependencies.
use cg_daemon::journal::{
    heal_on_startup, BaselineState, JournalStore, PlannedStep, RecoveryExecutor, TxKind, WalAction,
};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Inventory {
    rules: Result<Vec<String>, String>,
    writes: AtomicUsize,
}

impl Inventory {
    fn new(rules: Result<Vec<String>, String>) -> Self {
        Self {
            rules,
            writes: AtomicUsize::new(0),
        }
    }
    fn reject_write(&self) -> Result<(), String> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        Err("test forbids recovery mutations".into())
    }
}

impl RecoveryExecutor for Inventory {
    fn list_startup_firewall_rules(&self) -> Result<Vec<String>, String> {
        self.rules.clone()
    }
    fn list_managed_firewall_rules(&self) -> Result<Vec<String>, String> {
        panic!("startup must use complete read-only inventory")
    }
    fn remove_firewall_rule(&self, _: &str) -> Result<(), String> {
        self.reject_write()
    }
    fn clear_all_managed_firewall_rules(&self) -> Result<usize, String> {
        self.reject_write().map(|_| 0)
    }
    fn clear_strict_egress_rules(&self) -> Result<usize, String> {
        self.reject_write().map(|_| 0)
    }
    fn enable_nic_by_guid(&self, _: &str, _: &str) -> Result<(), String> {
        self.reject_write()
    }
    fn restore_timezone(&self, _: &str) -> Result<(), String> {
        self.reject_write()
    }
    fn restore_location(&self, _: Option<&str>, _: Option<&str>) -> Result<(), String> {
        self.reject_write()
    }
}

#[test]
fn startup_accepts_only_absent_journal_and_verified_empty_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let store = JournalStore::new(dir.path());
    let executor = Inventory::new(Ok(vec![]));
    let report = heal_on_startup(&store, &executor);
    assert!(report.ok && report.verified);
    assert!(!store.path().exists());
    assert_eq!(executor.writes.load(Ordering::SeqCst), 0);
}

#[test]
fn startup_preserves_committed_and_uncommitted_journals_byte_for_byte() {
    for committed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = JournalStore::new(dir.path());
        let mut tx = store
            .begin_tx(
                1,
                TxKind::GlobalCut,
                vec![PlannedStep {
                    step_id: 1,
                    description: "incomplete or active isolation".into(),
                    action: WalAction::GlobalFirewallCut {
                        rule_name: "BettBoxAI-Guard Cut All".into(),
                    },
                }],
                BaselineState::default(),
            )
            .unwrap();
        if committed {
            store.commit_tx(&mut tx).unwrap();
        }
        let before = std::fs::read(store.path()).unwrap();
        let executor = Inventory::new(Ok(vec![]));
        let report = heal_on_startup(&store, &executor);
        assert!(!report.ok && !report.verified);
        assert_eq!(std::fs::read(store.path()).unwrap(), before);
        assert_eq!(executor.writes.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn startup_preserves_corrupt_and_unreadable_journals() {
    for unreadable in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = JournalStore::new(dir.path());
        if unreadable {
            std::fs::create_dir(store.path()).unwrap();
        } else {
            std::fs::write(store.path(), b"{broken-journal").unwrap();
        }
        let executor = Inventory::new(Ok(vec![]));
        let report = heal_on_startup(&store, &executor);
        assert!(!report.ok && !report.verified);
        assert!(store.path().exists());
        if !unreadable {
            assert_eq!(std::fs::read(store.path()).unwrap(), b"{broken-journal");
        }
        assert_eq!(executor.writes.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn startup_preserves_orphan_primary_shield_and_strict_rules() {
    for name in [
        "BettBoxAI-Guard Cut All",
        "BettBoxAI-Guard-Shield-QUIC-claude-0",
        "BettBoxAI-StrictEgress-test",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = JournalStore::new(dir.path());
        let executor = Inventory::new(Ok(vec![name.into()]));
        let report = heal_on_startup(&store, &executor);
        assert!(!report.ok && !report.verified);
        assert_eq!(report.remaining_rules, vec![name]);
        assert_eq!(executor.writes.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn startup_inventory_failure_and_unsupported_executor_never_pass() {
    let dir = tempfile::tempdir().unwrap();
    let store = JournalStore::new(dir.path());
    let executor = Inventory::new(Err("COM query denied".into()));
    let report = heal_on_startup(&store, &executor);
    assert!(!report.ok && !report.verified);
    assert_eq!(executor.writes.load(Ordering::SeqCst), 0);
    let report = heal_on_startup(&store, &cg_daemon::journal::NoopRecoveryExecutor);
    assert!(!report.ok && !report.verified);
}

#[cfg(windows)]
#[test]
fn daemon_runtime_refuses_residue_or_unknown_inventory_before_initialization() {
    use cg_daemon::engine_runtime::PlatformProbeRunner;
    use cg_daemon::service_win::{DaemonConfig, DaemonRuntime, ShutdownPolicy};
    use std::sync::Arc;
    for rules in [
        Ok(vec!["BettBoxAI-Guard Block Out (claude)".into()]),
        Ok(vec!["BettBoxAI-StrictEgress-test".into()]),
        Err("inventory unavailable".into()),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let executor = Arc::new(Inventory::new(rules));
        let result = DaemonRuntime::start(
            DaemonConfig {
                pipe_name: format!(
                    r"\\.\pipe\BettBoxAI-startup-hold-test-{}",
                    std::process::id()
                ),
                data_dir: dir.path().to_path_buf(),
                shutdown_policy: ShutdownPolicy::default(),
                service_mode: false,
                enable_background_loop: true,
            },
            Arc::new(cg_platform::UnsupportedPlatformDriver::default()),
            Arc::new(PlatformProbeRunner),
            executor.clone(),
        );
        assert!(matches!(result, Err(ref error) if error.contains("Startup held")));
        assert_eq!(executor.writes.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

#[test]
fn coordinator_propagates_initialization_failure() {
    let result = cg_daemon::coordinator::try_start_coordinator_with::<(), _, &str>(|_| {
        Err("initialization held")
    });
    assert!(matches!(result, Err("initialization held")));
}

#[test]
fn platform_inventory_does_not_treat_unsupported_firewall_as_empty() {
    let executor = cg_daemon::journal::PlatformRecoveryExecutor::new(std::sync::Arc::new(
        cg_platform::UnsupportedPlatformDriver::default(),
    ));
    assert!(executor.list_startup_firewall_rules().is_err());
}
