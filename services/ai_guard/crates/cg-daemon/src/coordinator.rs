//! O(1) snapshot store and single-writer mutation coordinator queue.
//!
//! - [`PipeRequest::GetSnapshot`] reads [`SnapshotStore`] (`Arc<RwLock<GuardSnapshot>>`)
//!   in O(1) memory with ZERO syscalls, process scans, or queue blocking.
//! - All mutating/query IPC requests, background monitor ticks, async probe completions,
//!   and periodic telemetry updates flow through one dedicated single-writer coordinator thread.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;

use cg_core::CheckPurpose;

use crate::protocol::{
    AccessEvidence, AgentRuntimeStatus, AntigravityProxyStatus, DefenseSelfCheck, EnvCheck,
    ErrorCode, FeishuStatus, GuardSnapshot, LeakReport, LeakShieldStatus, MihomoStatus,
    OperationReceipt, PipeRequest, PipeResponse, ProbeResult, UpdateSummary,
};

const QUEUE_CAPACITY: usize = 256;

/// Thread-safe O(1) snapshot container backed by `Arc<RwLock<GuardSnapshot>>`.
#[derive(Clone, Debug)]
pub struct SnapshotStore {
    inner: Arc<RwLock<GuardSnapshot>>,
}

impl SnapshotStore {
    /// Creates a new store initialized with `initial`.
    pub fn new(initial: GuardSnapshot) -> Self {
        Self {
            inner: Arc::new(RwLock::new(initial)),
        }
    }

    /// Reads the current snapshot in O(1) with zero syscalls or process scans.
    pub fn read(&self) -> GuardSnapshot {
        match self.inner.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Atomically replaces the stored snapshot.
    pub fn replace(&self, next: GuardSnapshot) {
        match self.inner.write() {
            Ok(mut guard) => *guard = next,
            Err(mut poisoned) => **poisoned.get_mut() = next,
        }
    }

    /// Mutates the snapshot under the write lock.
    pub fn update(&self, f: impl FnOnce(&mut GuardSnapshot)) {
        match self.inner.write() {
            Ok(mut guard) => f(&mut guard),
            Err(mut poisoned) => f(poisoned.get_mut()),
        }
    }
}

/// Control signal returned by [`CoordinatorActor::on_event`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorControl {
    Continue,
    Stop,
}

/// Telemetry bundle computed off-thread and published into [`GuardEngine`].
#[derive(Clone, Debug)]
pub struct TelemetryBundle {
    pub cfg_rev: u64,
    pub runtime_epoch: u64,
    pub agents: Vec<AgentRuntimeStatus>,
    pub leak: LeakReport,
    pub leak_shield: LeakShieldStatus,
    pub mihomo: MihomoStatus,
    pub env: EnvCheck,
    pub antigravity_proxy: AntigravityProxyStatus,
    pub self_check: DefenseSelfCheck,
    pub updates: Option<UpdateSummary>,
    pub now_secs: u64,
}

/// Off-thread Bettbox patrol report carrying closed direct leaks and auto-repaired process mode.
#[derive(Clone, Debug)]
pub struct BettboxPatrolReport {
    pub cfg_rev: u64,
    pub runtime_epoch: u64,
    pub closed_leaks: Vec<cg_platform::bettbox_win::ClosedDirectLeak>,
    pub auto_fixed_process_mode: Option<String>,
    pub now_secs: u64,
}

/// Events serialized by the single-writer coordinator thread.
pub enum CoordinatorEvent {
    /// Internal coalesced monitor event. The worker presents it to actors as `Tick`.
    MonitorTick,
    Pipe {
        req: PipeRequest,
        reply: SyncSender<PipeResponse>,
    },
    Tick,
    SystemResumed,
    RoundFinished {
        cfg_rev: u64,
        runtime_epoch: u64,
        purpose: CheckPurpose,
        access: AccessEvidence,
        probes: Vec<(String, ProbeResult)>,
        now_secs: u64,
    },
    SingleTargetProbed {
        cfg_rev: u64,
        runtime_epoch: u64,
        target_id: String,
        access: AccessEvidence,
        probe: ProbeResult,
        now_secs: u64,
        reply: SyncSender<PipeResponse>,
    },
    FeishuTestFinished {
        result: Result<FeishuStatus, String>,
        now_secs: u64,
        reply: SyncSender<PipeResponse>,
    },
    AntigravityRepairFinished {
        result: Result<String, String>,
        now_secs: u64,
        reply: SyncSender<PipeResponse>,
    },
    MihomoSwitchFinished {
        cfg_rev: u64,
        runtime_epoch: u64,
        result: Result<String, String>,
        mihomo: MihomoStatus,
        now_secs: u64,
        reply: SyncSender<PipeResponse>,
    },
    BettboxConnectorSaved {
        summary: String,
        mihomo: MihomoStatus,
        now_secs: u64,
        reply: SyncSender<PipeResponse>,
    },
    BettboxFixProcessFinished {
        result: Result<String, String>,
        mihomo: MihomoStatus,
        now_secs: u64,
        reply: SyncSender<PipeResponse>,
    },
    AutoFailoverFinished {
        cfg_rev: u64,
        runtime_epoch: u64,
        stage: String,
        group: String,
        prev_landing: Option<String>,
        switched_to: String,
        result: Result<String, String>,
        mihomo: MihomoStatus,
        now_secs: u64,
    },
    BettboxPatrol(BettboxPatrolReport),
    Telemetry(Box<TelemetryBundle>),
    UpdatesChecked {
        summary: Box<UpdateSummary>,
        component: Option<String>,
        now_secs: u64,
        reply: Option<SyncSender<PipeResponse>>,
    },
    BeginStopping {
        reply: SyncSender<Result<OperationReceipt, String>>,
    },
    Shutdown,
}

/// Context passed to [`CoordinatorActor::on_event`].
pub struct CoordinatorContext<'a> {
    pub snapshot: &'a SnapshotStore,
    pub event_tx: &'a SyncSender<CoordinatorEvent>,
}

/// Stateful single-writer actor owned exclusively by the coordinator thread.
pub trait CoordinatorActor: Send + 'static {
    fn on_event(&mut self, event: CoordinatorEvent, ctx: &CoordinatorContext<'_>) -> ActorControl;
}

/// Cloneable handle to submit mutations/events or read O(1) [`GuardSnapshot`]s.
#[derive(Clone)]
pub struct CoordinatorHandle {
    snapshot: SnapshotStore,
    tx: SyncSender<CoordinatorEvent>,
    stopped: Arc<AtomicBool>,
    monitor_tick_pending: Arc<AtomicBool>,
    worker: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl CoordinatorHandle {
    /// Returns the latest committed [`GuardSnapshot`] in O(1) with zero syscalls or queue wait.
    pub fn snapshot(&self) -> GuardSnapshot {
        self.snapshot.read()
    }

    /// Updates the published snapshot directly (mainly for tests).
    pub fn update_snapshot(&self, f: impl FnOnce(&mut GuardSnapshot)) {
        self.snapshot.update(f);
    }

    /// Replaces the published snapshot atomically.
    pub fn replace_snapshot(&self, next: GuardSnapshot) {
        self.snapshot.replace(next);
    }

    /// Returns a clone of the coordinator event sender for background workers.
    pub fn event_sender(&self) -> SyncSender<CoordinatorEvent> {
        self.tx.clone()
    }

    /// Dispatches a [`PipeRequest`].
    ///
    /// - `GetSnapshot` reads `Arc<RwLock<GuardSnapshot>>` directly in O(1).
    /// - All other operations are serialized FIFO through the single-writer queue.
    pub fn dispatch(&self, req: PipeRequest) -> PipeResponse {
        if matches!(req, PipeRequest::GetSnapshot) {
            return PipeResponse::Snapshot {
                snapshot: Box::new(self.snapshot.read()),
            };
        }
        if matches!(req, PipeRequest::GetManagedStatus) {
            if let Some(state) = self.snapshot.read().managed {
                return PipeResponse::ManagedStatus { state };
            }
        }
        if self.stopped.load(Ordering::Acquire) {
            return PipeResponse::Error {
                code: ErrorCode::Busy,
                message: "daemon coordinator is shutting down".into(),
                receipt: None,
            };
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        match self.tx.try_send(CoordinatorEvent::Pipe {
            req,
            reply: reply_tx,
        }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                return PipeResponse::Error {
                    code: ErrorCode::Busy,
                    message: "mutation coordinator queue is full".into(),
                    receipt: None,
                };
            }
            Err(TrySendError::Disconnected(_)) => {
                return PipeResponse::Error {
                    code: ErrorCode::Internal,
                    message: "mutation coordinator stopped".into(),
                    receipt: None,
                };
            }
        }
        reply_rx.recv().unwrap_or_else(|_| PipeResponse::Error {
            code: ErrorCode::Internal,
            message: "mutation coordinator exited before replying".into(),
            receipt: None,
        })
    }

    /// Enqueues a background monitor tick (non-blocking; drops cleanly if busy).
    pub fn try_tick(&self) {
        if !self.stopped.load(Ordering::Acquire)
            && self
                .monitor_tick_pending
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            && self.tx.try_send(CoordinatorEvent::MonitorTick).is_err()
        {
            self.monitor_tick_pending.store(false, Ordering::Release);
        }
    }

    /// Notifies the coordinator that Windows resumed from sleep/hibernate (`PBT_APMRESUME*`).
    pub fn notify_system_resumed(&self) {
        if !self.stopped.load(Ordering::Acquire) {
            let _ = self.tx.try_send(CoordinatorEvent::SystemResumed);
        }
    }

    /// Enqueues off-thread telemetry updates (non-blocking).
    pub fn try_send_telemetry(&self, bundle: TelemetryBundle) {
        if !self.stopped.load(Ordering::Acquire) {
            let _ = self
                .tx
                .try_send(CoordinatorEvent::Telemetry(Box::new(bundle)));
        }
    }

    /// Enqueues off-thread Bettbox connection-audit and process-mode patrol events (non-blocking).
    pub fn try_send_bettbox_patrol(&self, report: BettboxPatrolReport) {
        if !self.stopped.load(Ordering::Acquire) {
            let _ = self.tx.try_send(CoordinatorEvent::BettboxPatrol(report));
        }
    }

    /// Drives the engine's `BeginStopping` Flow B cleanup protocol synchronously.
    pub fn begin_stopping_flow_b(&self) -> Result<OperationReceipt, String> {
        if self.stopped.load(Ordering::Acquire) {
            return Err("coordinator already stopped".to_string());
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(CoordinatorEvent::BeginStopping { reply: reply_tx })
            .map_err(|_| "coordinator channel disconnected".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "coordinator dropped stop reply".to_string())?
    }

    /// Signals the single-writer thread to stop and joins it (idempotent).
    pub fn shutdown(&self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            let _ = self.tx.send(CoordinatorEvent::Shutdown);
        }
        if let Ok(mut guard) = self.worker.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }
}

/// Starts the single-writer mutation coordinator thread from a factory receiving its [`CoordinatorEvent`] sender.
pub fn start_coordinator_with<T, F>(factory: F) -> (CoordinatorHandle, T)
where
    F: FnOnce(SyncSender<CoordinatorEvent>) -> (GuardSnapshot, Box<dyn CoordinatorActor>, T),
{
    try_start_coordinator_with::<T, _, std::convert::Infallible>(|tx| Ok(factory(tx)))
        .unwrap_or_else(|never| match never {})
}

/// Fallible initialization completes before spawning the mutation worker.
/// Initialization errors cannot leave a partially initialized actor running.
pub fn try_start_coordinator_with<T, F, E>(factory: F) -> Result<(CoordinatorHandle, T), E>
where
    F: FnOnce(
        SyncSender<CoordinatorEvent>,
    ) -> Result<(GuardSnapshot, Box<dyn CoordinatorActor>, T), E>,
{
    let (tx, rx) = mpsc::sync_channel::<CoordinatorEvent>(QUEUE_CAPACITY);
    let (initial_snapshot, mut actor, extra) = factory(tx.clone())?;
    let snapshot = SnapshotStore::new(initial_snapshot);
    let stopped = Arc::new(AtomicBool::new(false));
    let monitor_tick_pending = Arc::new(AtomicBool::new(false));
    let worker_tick_pending = monitor_tick_pending.clone();
    let worker_snapshot = snapshot.clone();
    let worker_tx = tx.clone();

    let handle = std::thread::Builder::new()
        .name("cg-mutation-coordinator".to_string())
        .spawn(move || {
            let ctx = CoordinatorContext {
                snapshot: &worker_snapshot,
                event_tx: &worker_tx,
            };
            while let Ok(event) = rx.recv() {
                if matches!(event, CoordinatorEvent::Shutdown) {
                    break;
                }
                let coalesced_tick = matches!(event, CoordinatorEvent::MonitorTick);
                let event = if coalesced_tick {
                    CoordinatorEvent::Tick
                } else {
                    event
                };
                let control = actor.on_event(event, &ctx);
                if coalesced_tick {
                    worker_tick_pending.store(false, Ordering::Release);
                }
                if control == ActorControl::Stop {
                    break;
                }
            }
        })
        .expect("failed to spawn mutation coordinator thread");

    Ok((
        CoordinatorHandle {
            snapshot,
            tx,
            stopped,
            monitor_tick_pending,
            worker: Arc::new(Mutex::new(Some(handle))),
        },
        extra,
    ))
}

/// Starts the single-writer mutation coordinator thread and returns its [`CoordinatorHandle`].
pub fn start_coordinator(
    initial_snapshot: GuardSnapshot,
    actor: Box<dyn CoordinatorActor>,
) -> CoordinatorHandle {
    let (handle, ()) = start_coordinator_with(|_| (initial_snapshot, actor, ()));
    handle
}

#[cfg(test)]
mod monitor_queue_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    struct SlowTickActor {
        ticks: Arc<AtomicUsize>,
        started: SyncSender<()>,
        release: mpsc::Receiver<()>,
    }

    impl CoordinatorActor for SlowTickActor {
        fn on_event(
            &mut self,
            event: CoordinatorEvent,
            _: &CoordinatorContext<'_>,
        ) -> ActorControl {
            match event {
                CoordinatorEvent::Tick => {
                    if self.ticks.fetch_add(1, Ordering::AcqRel) == 0 {
                        self.started.send(()).unwrap();
                        self.release.recv_timeout(Duration::from_secs(5)).unwrap();
                    }
                }
                CoordinatorEvent::Pipe { reply, .. } => {
                    let _ = reply.send(PipeResponse::Ack {
                        receipt: None,
                        snapshot: None,
                    });
                }
                _ => {}
            }
            ActorControl::Continue
        }
    }

    #[test]
    fn slow_monitor_check_cannot_accumulate_ahead_of_user_commands() {
        let ticks = Arc::new(AtomicUsize::new(0));
        let (started, started_rx) = mpsc::sync_channel(1);
        let (release, release_rx) = mpsc::sync_channel(1);
        let handle = start_coordinator(
            GuardSnapshot::default(),
            Box::new(SlowTickActor {
                ticks: ticks.clone(),
                started,
                release: release_rx,
            }),
        );
        handle.try_tick();
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        for _ in 0..64 {
            handle.try_tick();
        }
        let (reply, received) = mpsc::sync_channel(1);
        handle
            .event_sender()
            .send(CoordinatorEvent::Pipe {
                req: PipeRequest::RecheckNow { target_id: None },
                reply,
            })
            .unwrap();
        release.send(()).unwrap();
        assert!(matches!(
            received.recv_timeout(Duration::from_secs(5)),
            Ok(PipeResponse::Ack { .. })
        ));
        assert_eq!(
            ticks.load(Ordering::Acquire),
            1,
            "Only one queued or running monitor check may exist"
        );
        handle.try_tick();
        let _ = handle.dispatch(PipeRequest::RecheckNow { target_id: None });
        assert_eq!(
            ticks.load(Ordering::Acquire),
            2,
            "A completed check must allow the next monitor check"
        );
        handle.shutdown();
    }

    #[test]
    fn a_full_queue_does_not_permanently_suppress_future_monitor_checks() {
        let ticks = Arc::new(AtomicUsize::new(0));
        let (started, started_rx) = mpsc::sync_channel(1);
        let (release, release_rx) = mpsc::sync_channel(1);
        let handle = start_coordinator(
            GuardSnapshot::default(),
            Box::new(SlowTickActor {
                ticks: ticks.clone(),
                started,
                release: release_rx,
            }),
        );
        handle.event_sender().send(CoordinatorEvent::Tick).unwrap();
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        for _ in 0..QUEUE_CAPACITY {
            let (reply, _) = mpsc::sync_channel(1);
            handle
                .event_sender()
                .try_send(CoordinatorEvent::Pipe {
                    req: PipeRequest::RecheckNow { target_id: None },
                    reply,
                })
                .unwrap();
        }
        handle.try_tick();
        release.send(()).unwrap();
        let (reply, received) = mpsc::sync_channel(1);
        handle
            .event_sender()
            .send(CoordinatorEvent::Pipe {
                req: PipeRequest::RecheckNow { target_id: None },
                reply,
            })
            .unwrap();
        received.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(ticks.load(Ordering::Acquire), 1);
        handle.try_tick();
        let _ = handle.dispatch(PipeRequest::RecheckNow { target_id: None });
        assert_eq!(ticks.load(Ordering::Acquire), 2);
        handle.shutdown();
    }
}
