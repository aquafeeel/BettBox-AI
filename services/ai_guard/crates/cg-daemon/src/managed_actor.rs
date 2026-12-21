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

#[derive(Debug, PartialEq, Eq)]
struct ManagedNotification {
    class: &'static str,
    title: &'static str,
    body: &'static str,
}

fn transition_changed(before: &ManagedGuardStatus, after: &ManagedGuardStatus) -> bool {
    before.phase != after.phase
        || before.generation != after.generation
        || before.enrolled != after.enrolled
        || before.blocked_verified != after.blocked_verified
        || before.core_verified != after.core_verified
        || before.proxy_port != after.proxy_port
        || before.expected_ip != after.expected_ip
        || before.observed_ip != after.observed_ip
}

fn transition_notification(
    before: &ManagedGuardStatus,
    after: &ManagedGuardStatus,
) -> Option<ManagedNotification> {
    if !transition_changed(before, after) {
        return None;
    }
    let verified_route = after.enrolled
        && after.generation > 0
        && after.phase == "active"
        && after.core_verified
        && !after.blocked_verified
        && after.proxy_port == 17890
        && after.expected_ip.is_some()
        && after.expected_ip == after.observed_ip;
    if verified_route {
        Some(ManagedNotification {
            class: "recover",
            title: "BettBox-AI 住宅链路已通过核验",
            body: "固定住宅出口与专用代理核心已核验，可以通过专用代理访问网络。当前实验版本仍有子进程及系统 DNS 隔离限制。",
        })
    } else if after.enrolled
        && (!after.blocked_verified || after.core_verified || after.phase == "active")
    {
        Some(ManagedNotification {
            class: "protection_unverified",
            title: "BettBox-AI 保护阻断尚未确认",
            body: "服务尚未确认已登记程序路径的完整阻断。请立即关闭相关软件并检查保护状态。当前实验保护不能保证所有流量都被阻止。",
        })
    } else if after.enrolled
        && (before.phase == "active" || (before.enrolled && !before.blocked_verified))
    {
        Some(ManagedNotification {
            class: "trip",
            title: "BettBox-AI 住宅链路已暂停",
            body: "服务已核验已登记程序路径的阻断。当前实验版本尚未覆盖未登记子进程及系统代发 DNS。请在 BettBox-AI 查看保护状态。",
        })
    } else {
        None
    }
}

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
        if !transition_changed(before, &after) {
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
        if let Some(notification) = transition_notification(before, &after) {
            self.notifier
                .enqueue(notification.class, notification.title, notification.body);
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
            PipeRequest::PrepareManagedLaunch{program_path}=>self.engine.prepare_launch(&program_path).map(|state|PipeResponse::ManagedStatus{state}).unwrap_or_else(Self::error),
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
                        | PipeRequest::PrepareManagedLaunch { .. }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn active() -> ManagedGuardStatus {
        ManagedGuardStatus {
            enrolled: true,
            generation: 1,
            phase: "active".into(),
            core_verified: true,
            proxy_port: 17890,
            expected_ip: Some("8.8.8.8".into()),
            observed_ip: Some("8.8.8.8".into()),
            ..Default::default()
        }
    }

    fn held(verified: bool) -> ManagedGuardStatus {
        ManagedGuardStatus {
            phase: "held".into(),
            blocked_verified: verified,
            core_verified: false,
            ..active()
        }
    }

    #[test]
    fn an_unverified_hold_requires_an_explicit_warning() {
        let notice = transition_notification(&active(), &held(false)).unwrap();
        assert_eq!(notice.class, "protection_unverified");
        assert!(notice.title.contains("尚未确认"));
        assert!(notice.body.contains("请立即关闭"));
        assert!(!notice.body.contains("已停止联网"));
    }

    #[test]
    fn a_verified_path_hold_explains_the_remaining_isolation_limits() {
        let notice = transition_notification(&active(), &held(true)).unwrap();
        assert_eq!(notice.class, "trip");
        assert!(notice.body.contains("已登记程序路径"));
        assert!(notice.body.contains("子进程") && notice.body.contains("DNS"));
        assert!(!notice.body.contains("受保护软件已停止联网"));
    }

    #[test]
    fn recovery_requires_consistent_verified_core_and_pinned_exit() {
        let mut after = active();
        after.core_verified = false;
        assert!(!transition_notification(&held(true), &after).is_some_and(|n| n.class == "recover"));
        after = active();
        after.blocked_verified = true;
        assert!(!transition_notification(&held(true), &after).is_some_and(|n| n.class == "recover"));
        after = active();
        after.observed_ip = Some("1.1.1.1".into());
        assert!(!transition_notification(&held(true), &after).is_some_and(|n| n.class == "recover"));
        after = active();
        after.expected_ip = None;
        after.observed_ip = None;
        assert!(!transition_notification(&held(true), &after).is_some_and(|n| n.class == "recover"));
    }

    #[test]
    fn verified_recovery_describes_the_proxy_route_without_claiming_full_isolation() {
        let notice = transition_notification(&held(true), &active()).unwrap();
        assert_eq!(notice.class, "recover");
        assert!(notice.body.contains("专用代理"));
        assert!(notice.body.contains("实验"));
        assert!(!notice.body.contains("受保护软件已恢复联网"));
    }

    #[test]
    fn loss_of_hold_verification_is_reported_even_without_a_phase_change() {
        assert!(transition_changed(&held(true), &held(false)));
        let notice = transition_notification(&held(true), &held(false)).unwrap();
        assert_eq!(notice.class, "protection_unverified");
    }

    #[test]
    fn repeated_identical_snapshots_do_not_repeat_notifications() {
        assert!(!transition_changed(&active(), &active()));
        assert!(transition_notification(&active(), &active()).is_none());
        assert!(transition_notification(&held(true), &held(true)).is_none());
    }

    #[test]
    fn an_unenrolled_snapshot_never_claims_a_verified_hold() {
        assert!(transition_notification(&active(), &ManagedGuardStatus::default()).is_none());
    }
}
