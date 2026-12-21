//! Serializes managed transactions with legacy commands and background checks.
use crate::{
    coordinator::{ActorControl, CoordinatorActor, CoordinatorContext, CoordinatorEvent},
    feishu::FeishuNotifier,
    managed_config::{ManagedConfigEngine, ManagedDriver},
};
use cg_protocol::{
    ErrorCode, GuardSnapshot, Lifecycle, LogEntry, LogLevel, ManagedGuardStatus, PipeRequest,
    PipeResponse, ProtectionState,
};
use std::{
    collections::VecDeque,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

pub struct ManagedActor<D: ManagedDriver> {
    engine: ManagedConfigEngine<D>,
    legacy: Option<Box<dyn CoordinatorActor>>,
    notifier: Arc<FeishuNotifier>,
    flushing: Arc<AtomicBool>,
    logs: VecDeque<LogEntry>,
    next_log: u64,
}

impl<D: ManagedDriver> ManagedActor<D> {
    pub fn new(
        engine: ManagedConfigEngine<D>,
        legacy: Option<Box<dyn CoordinatorActor>>,
        data_dir: &Path,
    ) -> Self {
        Self {
            engine,
            legacy,
            notifier: Arc::new(FeishuNotifier::load(data_dir)),
            flushing: Arc::new(AtomicBool::new(false)),
            logs: VecDeque::new(),
            next_log: 0,
        }
    }

    pub fn status(&self) -> ManagedGuardStatus {
        let mut status = self.engine.status();
        status.notification = self.notifier.status();
        status
    }

    pub fn decorate_snapshot(&self, snapshot: &mut GuardSnapshot) {
        let status = self.status();
        if status.enrolled {
            snapshot.version = crate::protocol::DAEMON_VERSION.into();
            snapshot.platform = "windows".into();
            snapshot.network_isolation_supported = true;
            snapshot.lifecycle = Lifecycle::Armed;
            snapshot.protection = if status.phase == "active" && status.core_verified {
                ProtectionState::Monitoring
            } else if status.blocked_verified {
                ProtectionState::NetworkReadyAppHeld
            } else {
                ProtectionState::Degraded
            };
            snapshot.cfg_rev = status.generation;
            snapshot.checked_at = status.checked_at;
            snapshot.checking = false;
            snapshot.last_error = status.message.clone();
            snapshot.tripped = None;
            snapshot.config.bettbox_enabled = false;
            snapshot.config.guarded_agents.clear();
            snapshot.targets.clear();
            snapshot.recent_logs = self.logs.iter().cloned().collect();
            snapshot.feishu = status.notification.clone();
        }
        snapshot.managed = Some(status);
    }

    fn publish(&self, ctx: &CoordinatorContext<'_>) {
        ctx.snapshot.update(|s| self.decorate_snapshot(s));
    }

    fn error(message: impl Into<String>) -> PipeResponse {
        PipeResponse::Error {
            code: ErrorCode::IllegalState,
            message: message.into(),
            receipt: None,
        }
    }

    fn flush_if_due(&self) {
        if self.notifier.status().queued == 0
            || self
                .flushing
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return;
        }
        let notifier = self.notifier.clone();
        let flushing = self.flushing.clone();
        if std::thread::Builder::new()
            .name("managed-notify".into())
            .spawn(move || {
                struct Reset(Arc<AtomicBool>);
                impl Drop for Reset {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _reset = Reset(flushing);
                notifier.flush_due(&cg_platform::probe_http::NetworkPolicy::direct());
            })
            .is_err()
        {
            self.flushing.store(false, Ordering::Release);
        }
    }

    fn transitioned(&mut self, before: &ManagedGuardStatus) {
        let after = self.engine.status();
        if before.phase == after.phase && before.generation == after.generation {
            return;
        }
        self.next_log = self.next_log.saturating_add(1);
        let entry = LogEntry {
            id: self.next_log,
            timestamp: crate::protocol::now_unix_secs(),
            level: if after.phase == "active" {
                LogLevel::Info
            } else {
                LogLevel::Warn
            },
            category: "managed".into(),
            message: format!(
                "Managed configuration generation {} entered {}",
                after.generation, after.phase
            ),
            ..LogEntry::default()
        };
        self.logs.push_back(entry);
        if self.logs.len() > 128 {
            self.logs.pop_front();
        }
        if before.phase == "active" && after.phase != "active" {
            self.notifier.enqueue("trip","BettBox-AI 已暂停受保护软件联网","住宅链路异常或配置正在变更。受保护软件已停止联网，其他软件可继续使用本机网络。请在 BettBox-AI 查看保护状态。");
        } else if after.phase == "active" {
            self.notifier.enqueue(
                "recover",
                "BettBox-AI 住宅链路已通过核验",
                "固定出口与代理配置已核验，受保护软件已恢复联网。",
            );
        }
        self.flush_if_due();
    }

    fn managed_request(
        &mut self,
        req: PipeRequest,
        reply: std::sync::mpsc::SyncSender<PipeResponse>,
        ctx: &CoordinatorContext<'_>,
    ) {
        let before = self.engine.status();
        let response=match req {
            PipeRequest::GetManagedStatus=>PipeResponse::ManagedStatus{state:self.status()},
            PipeRequest::GuardedBegin{request}=>self.engine.begin(request).map(|receipt|PipeResponse::GuardedReceipt{receipt}).unwrap_or_else(Self::error),
            PipeRequest::GuardedApply{receipt}=>self.engine.apply(&receipt).map(|receipt|PipeResponse::GuardedReceipt{receipt}).unwrap_or_else(Self::error),
            PipeRequest::GuardedCommit{receipt}=>self.engine.verify_and_commit(&receipt).map(|receipt|PipeResponse::GuardedReceipt{receipt}).unwrap_or_else(Self::error),
            PipeRequest::GuardedCancel{request_id}=>self.engine.cancel(&request_id).map(|receipt|PipeResponse::GuardedHold{receipt}).unwrap_or_else(Self::error),
            PipeRequest::SaveFeishuConfig{enabled,webhook,secret,clear_secret}=>{
                match self.notifier.save_config(enabled,webhook,secret,clear_secret){Ok(_)=>PipeResponse::ManagedStatus{state:self.status()},Err(_)=>Self::error("Notification settings were not saved. Check the official webhook and signing secret")}
            }
            PipeRequest::TestFeishu{webhook,secret}=>{
                let notifier=self.notifier.clone();
                let fallback=reply.clone();
                if std::thread::Builder::new().name("managed-notify-test".into()).spawn(move||{
                    let response=match notifier.send_test(&cg_platform::probe_http::NetworkPolicy::direct(),webhook.as_deref(),secret.as_deref()){Ok(_)=>PipeResponse::Ack{receipt:None,snapshot:None},Err(_)=>Self::error("Notification test did not receive a successful receipt")};let _=reply.send(response);
                }).is_err(){let _=fallback.send(Self::error("Notification worker is unavailable"));}
                return;
            }
            PipeRequest::QueryLogs{limit,..}=>PipeResponse::Logs{entries:self.logs.iter().rev().take(limit.unwrap_or(100).min(128)).cloned().collect(),total:self.logs.len()},
            PipeRequest::CheckLaunchGate{..}=>PipeResponse::LaunchGate{allowed:before.phase=="active"&&before.core_verified,reason:if before.phase=="active" {"The pinned residential route is verified"}else{"Protected applications remain held until the pinned residential route is verified"}.into(),snapshot:None},
            _=>Self::error("This installation uses service-owned residential protection. Legacy routing and release commands are disabled"),
        };
        self.transitioned(&before);
        self.publish(ctx);
        let _ = reply.send(response);
    }
}

impl<D: ManagedDriver> CoordinatorActor for ManagedActor<D> {
    fn on_event(&mut self, event: CoordinatorEvent, ctx: &CoordinatorContext<'_>) -> ActorControl {
        match event {
            CoordinatorEvent::Pipe { req, reply } => {
                let managed = matches!(
                    req,
                    PipeRequest::GetManagedStatus
                        | PipeRequest::GuardedBegin { .. }
                        | PipeRequest::GuardedApply { .. }
                        | PipeRequest::GuardedCommit { .. }
                        | PipeRequest::GuardedCancel { .. }
                        | PipeRequest::SaveFeishuConfig { .. }
                        | PipeRequest::TestFeishu { .. }
                        | PipeRequest::QueryLogs { .. }
                        | PipeRequest::CheckLaunchGate { .. }
                );
                if managed || self.engine.enrolled() {
                    self.managed_request(req, reply, ctx);
                } else if let Some(legacy) = self.legacy.as_mut() {
                    let control = legacy.on_event(CoordinatorEvent::Pipe { req, reply }, ctx);
                    self.publish(ctx);
                    return control;
                } else {
                    let _ = reply.send(Self::error("The legacy coordinator is unavailable"));
                }
            }
            CoordinatorEvent::Tick | CoordinatorEvent::SystemResumed if self.engine.enrolled() => {
                let before = self.engine.status();
                self.engine.tick();
                self.transitioned(&before);
                self.flush_if_due();
                self.publish(ctx);
            }
            CoordinatorEvent::BeginStopping { reply } if self.engine.enrolled() => {
                let verified = self.engine.shutdown_hold();
                self.publish(ctx);
                let _ = reply.send(if verified {
                    Ok(cg_protocol::OperationReceipt::new(
                        "managed-shutdown-hold",
                        cg_protocol::OperationStatus::Verified,
                    ))
                } else {
                    Err("Managed shutdown hold could not be fully verified".into())
                });
            }
            CoordinatorEvent::SingleTargetProbed { reply, .. }
            | CoordinatorEvent::FeishuTestFinished { reply, .. }
            | CoordinatorEvent::AntigravityRepairFinished { reply, .. }
            | CoordinatorEvent::MihomoSwitchFinished { reply, .. }
            | CoordinatorEvent::BettboxConnectorSaved { reply, .. }
            | CoordinatorEvent::BettboxFixProcessFinished { reply, .. }
                if self.engine.enrolled() =>
            {
                let _ = reply.send(Self::error(
                    "A legacy operation was superseded by managed protection",
                ));
            }
            event => {
                if !self.engine.enrolled() {
                    if let Some(legacy) = self.legacy.as_mut() {
                        let control = legacy.on_event(event, ctx);
                        self.publish(ctx);
                        return control;
                    }
                }
            }
        }
        ActorControl::Continue
    }
}

impl<D: ManagedDriver> Drop for ManagedActor<D> {
    fn drop(&mut self) {
        let _ = self.engine.shutdown_hold();
    }
}

/// A service-owned tick thread. It never performs OS mutations itself.
pub struct ManagedMonitor {
    stopped: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl ManagedMonitor {
    pub fn start(coordinator: crate::coordinator::CoordinatorHandle) -> Result<Self, String> {
        let stopped = Arc::new(AtomicBool::new(false));
        let flag = stopped.clone();
        let worker = std::thread::Builder::new()
            .name("managed-monitor".into())
            .spawn(move || {
                while !flag.load(Ordering::Acquire) {
                    if coordinator
                        .snapshot()
                        .managed
                        .as_ref()
                        .is_some_and(|s| s.enrolled)
                    {
                        coordinator.try_tick();
                    }
                    std::thread::park_timeout(std::time::Duration::from_secs(1));
                }
            })
            .map_err(|_| "Managed monitor could not be started".to_string())?;
        Ok(Self {
            stopped,
            worker: Some(worker),
        })
    }
    pub fn shutdown(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}
impl Drop for ManagedMonitor {
    fn drop(&mut self) {
        self.shutdown();
    }
}
