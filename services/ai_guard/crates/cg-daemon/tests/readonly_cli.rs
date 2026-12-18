//! Real CLI and Windows pipe, with an in-memory actor and no platform driver.
#![cfg(windows)]

use cg_daemon::coordinator::{
    start_coordinator, ActorControl, CoordinatorActor, CoordinatorContext, CoordinatorEvent,
};
use cg_daemon::ipc_pipe::PipeServer;
use cg_daemon::protocol::GuardSnapshot;
use std::process::Command;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

struct ReadOnlyActor(Arc<AtomicUsize>);

impl CoordinatorActor for ReadOnlyActor {
    fn on_event(&mut self, event: CoordinatorEvent, _: &CoordinatorContext<'_>) -> ActorControl {
        if matches!(event, CoordinatorEvent::Shutdown) {
            return ActorControl::Stop;
        }
        // GetSnapshot is handled from memory without dispatching to this actor.
        self.0.fetch_add(1, Ordering::SeqCst);
        ActorControl::Continue
    }
}

#[test]
fn real_cli_reads_mock_pipe_without_mutating_or_reporting_protection() {
    let mutations = Arc::new(AtomicUsize::new(0));
    let coordinator = start_coordinator(
        GuardSnapshot::default(),
        Box::new(ReadOnlyActor(mutations.clone())),
    );
    let pipe = format!(r"\\.\pipe\BettBoxAI-readonly-test-{}", std::process::id());
    let server = PipeServer::start(&pipe, coordinator.clone()).expect("start mock pipe");
    let result = Command::new(env!("CARGO_BIN_EXE_claudeguard-cli"))
        .args(["--check", "--pipe", &pipe, "--timeout-ms", "2000"])
        .env_remove("BETTBOX_AI_GUARD_PIPE_NAME")
        .env_remove("BETTBOX_AI_GUARD_DATA_DIR")
        .output();
    server.shutdown();
    coordinator.shutdown();

    let output = result.expect("run read-only CLI");
    assert_eq!(output.status.code(), Some(2));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON output");
    assert_eq!(json["daemon_online"], true);
    assert_eq!(json["passed"], false);
    assert_eq!(mutations.load(Ordering::SeqCst), 0);
}
