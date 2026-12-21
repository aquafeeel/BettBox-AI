//! Scriptable and emergency CLI (`claudeguard-cli`) implementation.
//!
//! Commands:
//! - `--check` / `check`: queries daemon snapshot (with optional `--recheck`), prints structured JSON,
//!   exits `0` if passed or `2` if not passed (including offline/unconfigured/disarmed/unverified).
//! - `--restore` / `restore`: contacts live daemon over Named Pipe for Flow B disarm & restore,
//!   automatically falling back to offline WAL journal recovery when the service is down.
//! - `--status` / `status`: prints service, WAL journal, disarm marker, and live snapshot status as JSON.

use std::path::{Path, PathBuf};

use crate::disarm;
use crate::ipc_pipe::{resolve_pipe_name, PipeClient, PipeError};
use crate::journal::{self, JournalStore, LoadedJournal, RecoveryExecutor};
use crate::protocol::{snapshot_is_check_passed, PipeRequest, PipeResponse, DAEMON_VERSION};
use crate::service_win;

/// Parsed CLI command mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliCommand {
    ManagedMarker,
    ManagedStatus,
    ManagedRequest,
    ManagedConfigure,
    ManagedAdminRequest,
    ManagedAdminHelper { endpoint: String, parent_pid: u32 },
    ManagedLaunch,
    Check { recheck: bool },
    Restore,
    Status,
    Version,
    Help,
}

/// Parsed CLI options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliArgs {
    pub command: CliCommand,
    pub pipe_name: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub timeout_ms: u32,
}

/// Structured output returned by [`run_cli_with_executor`].
#[derive(Clone, Debug)]
pub struct CliOutput {
    pub exit_code: i32,
    pub json: Option<serde_json::Value>,
    pub text: Option<String>,
    pub stderr: Option<String>,
}

const HELP_TEXT: &str = "\
ClaudeGuard v4 CLI (claudeguard-cli)

USAGE:
    claudeguard-cli [--check | --restore | --status] [OPTIONS]

COMMANDS:
    --check,   check     Verify egress compliance via daemon; exit 0=pass, 2=not passed
    --restore, restore   Disarm and restore network/firewall (live pipe or offline WAL fallback)
    --status,  status    Print daemon, Windows Service, and WAL journal status JSON
    --version            Print version
    --help, -h           Print this help

OPTIONS:
    --recheck            With --check: trigger RecheckNow before reading snapshot
    --pipe <NAME>        Override Named Pipe (or set BETTBOX_AI_GUARD_PIPE_NAME)
    --data-dir <PATH>    Override WAL data dir (or set BETTBOX_AI_GUARD_DATA_DIR)
    --timeout-ms <MS>    Pipe connect timeout in milliseconds (default: 3000)
";

/// Parses command-line arguments (excluding `argv[0]`).
pub fn parse_args(args: &[String]) -> Result<CliArgs, String> {
    let mut command: Option<CliCommand> = None;
    let mut recheck = false;
    let mut pipe_name: Option<String> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut timeout_ms: u32 = 3000;
    let mut command_count = 0;
    let mut approval_mode = false;
    let mut helper_mode = false;
    let mut approval_endpoint: Option<String> = None;
    let mut parent_pid: Option<u32> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(
            arg,
            "--check"
                | "check"
                | "--restore"
                | "restore"
                | "--status"
                | "status"
                | "--managed-marker"
                | "--managed-status"
                | "--managed-request"
                | "--managed-launch"
                | "--managed-configure"
                | "--managed-admin-request"
                | "--managed-admin-helper"
                | "--version"
                | "-V"
                | "--help"
                | "-h"
        ) {
            command_count += 1;
        }
        match arg {
            "--check" | "check" => command = Some(CliCommand::Check { recheck }),
            "--restore" | "restore" => command = Some(CliCommand::Restore),
            "--status" | "status" => command = Some(CliCommand::Status),
            "--managed-marker" => command = Some(CliCommand::ManagedMarker),
            "--managed-status" => command = Some(CliCommand::ManagedStatus),
            "--managed-request" => command = Some(CliCommand::ManagedRequest),
            "--managed-configure" => {
                approval_mode = true;
                command = Some(CliCommand::ManagedConfigure);
            }
            "--managed-admin-request" => {
                approval_mode = true;
                command = Some(CliCommand::ManagedAdminRequest);
            }
            "--managed-admin-helper" => {
                approval_mode = true;
                helper_mode = true;
            }
            "--approval-pipe" => {
                i += 1;
                if approval_endpoint.is_some() {
                    return Err("Duplicate administrator approval endpoint".into());
                }
                approval_endpoint = Some(
                    args.get(i)
                        .ok_or("Administrator approval endpoint is required")?
                        .clone(),
                );
            }
            "--parent-pid" => {
                i += 1;
                if parent_pid.is_some() {
                    return Err("Duplicate administrator approval parent".into());
                }
                parent_pid = Some(
                    args.get(i)
                        .ok_or("Administrator approval parent is required")?
                        .parse()
                        .map_err(|_| "Invalid administrator approval parent")?,
                );
            }
            "--managed-launch" => command = Some(CliCommand::ManagedLaunch),
            "--version" | "-V" => command = Some(CliCommand::Version),
            "--help" | "-h" => command = Some(CliCommand::Help),
            "--recheck" => {
                recheck = true;
                if let Some(CliCommand::Check { recheck: ref mut r }) = command {
                    *r = true;
                }
            }
            "--pipe" => {
                i += 1;
                let val = args.get(i).ok_or("--pipe requires a value")?;
                pipe_name = Some(val.clone());
            }
            "--data-dir" => {
                i += 1;
                let val = args.get(i).ok_or("--data-dir requires a value")?;
                data_dir = Some(PathBuf::from(val));
            }
            "--timeout-ms" => {
                i += 1;
                let val = args.get(i).ok_or("--timeout-ms requires a value")?;
                timeout_ms = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --timeout-ms value: {val}"))?;
            }
            other => {
                return Err(format!("unknown argument '{other}' (run with --help)"));
            }
        }
        i += 1;
    }

    if approval_mode && (command_count != 1 || pipe_name.is_some() || data_dir.is_some() || recheck)
    {
        return Err(
            "Administrator-approved operations require the fixed protection service".into(),
        );
    }
    if helper_mode {
        let endpoint = approval_endpoint
            .take()
            .ok_or("Administrator approval endpoint is required")?;
        let parent_pid = parent_pid
            .take()
            .filter(|pid| *pid > 0)
            .ok_or("Administrator approval parent is required")?;
        #[cfg(windows)]
        crate::managed_admin_win::validate_endpoint(&endpoint)?;
        command = Some(CliCommand::ManagedAdminHelper {
            endpoint,
            parent_pid,
        });
    } else if approval_endpoint.is_some() || parent_pid.is_some() {
        return Err("Administrator helper parameters require the internal helper mode".into());
    }
    let command = command.unwrap_or(CliCommand::Help);
    if command == CliCommand::ManagedLaunch
        && (pipe_name.is_some() || data_dir.is_some() || recheck)
    {
        return Err("Protected launch cannot override service, journal or recheck options".into());
    }
    Ok(CliArgs {
        command,
        pipe_name,
        data_dir,
        timeout_ms,
    })
}

/// Executes a CLI invocation with injectable pipe/data-dir defaults and offline [`RecoveryExecutor`].
pub fn run_cli_with_executor(
    args: &[String],
    default_pipe: Option<&str>,
    default_data_dir: Option<&Path>,
    offline_executor: &dyn RecoveryExecutor,
) -> CliOutput {
    let parsed = match parse_args(args) {
        Ok(p) => p,
        Err(err) => {
            return CliOutput {
                exit_code: 1,
                json: Some(serde_json::json!({
                    "ok": false,
                    "error": err,
                })),
                text: None,
                stderr: Some(err),
            };
        }
    };

    let pipe_name = resolve_pipe_name(parsed.pipe_name.as_deref().or(default_pipe));
    let data_dir = journal::resolve_data_dir(parsed.data_dir.as_deref().or(default_data_dir));

    match parsed.command {
        CliCommand::ManagedMarker => run_managed_marker(),
        CliCommand::ManagedStatus => run_managed_status(&pipe_name, parsed.timeout_ms),
        CliCommand::ManagedRequest => {
            use std::io::Read;
            let mut bytes = Vec::new();
            match std::io::stdin()
                .take((crate::ipc_pipe::MAX_REQUEST_FRAME_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
            {
                Ok(_) => run_managed_request(&pipe_name, parsed.timeout_ms, &bytes),
                Err(_) => managed_error("Guarded request input is unavailable"),
            }
        }
        CliCommand::ManagedConfigure | CliCommand::ManagedAdminRequest => {
            use std::io::Read;
            let mut bytes = Vec::new();
            if std::io::stdin()
                .take((crate::ipc_pipe::MAX_REQUEST_FRAME_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .is_err()
            {
                return managed_error("Administrator-approved input is unavailable");
            }
            run_approval_request(&bytes, parsed.command == CliCommand::ManagedConfigure)
        }
        CliCommand::ManagedAdminHelper {
            endpoint,
            parent_pid,
        } => {
            #[cfg(windows)]
            let success = crate::managed_admin_win::run_helper(&endpoint, parent_pid).is_ok();
            #[cfg(not(windows))]
            let success = {
                let _ = (endpoint, parent_pid);
                false
            };
            CliOutput {
                exit_code: if success { 0 } else { 2 },
                json: None,
                text: None,
                stderr: None,
            }
        }
        CliCommand::ManagedLaunch => {
            use std::io::Read;
            let mut bytes = Vec::new();
            if std::io::stdin()
                .take((crate::ipc_pipe::MAX_REQUEST_FRAME_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .is_err()
            {
                return managed_error("Protected launch input is unavailable");
            }
            run_managed_launch(&bytes)
        }
        CliCommand::Version => CliOutput {
            exit_code: 0,
            json: None,
            text: Some(format!("claudeguard-cli {DAEMON_VERSION}")),
            stderr: None,
        },
        CliCommand::Help => CliOutput {
            exit_code: 0,
            json: None,
            text: Some(HELP_TEXT.to_string()),
            stderr: None,
        },
        CliCommand::Check { recheck } => run_check(&pipe_name, parsed.timeout_ms, recheck),
        CliCommand::Restore => {
            run_restore(&pipe_name, &data_dir, parsed.timeout_ms, offline_executor)
        }
        CliCommand::Status => run_status(&pipe_name, &data_dir, parsed.timeout_ms),
    }
}

fn run_check(pipe_name: &str, timeout_ms: u32, recheck: bool) -> CliOutput {
    let mut client = match PipeClient::connect(pipe_name, timeout_ms) {
        Ok(c) => c,
        Err(err) => {
            return CliOutput {
                exit_code: 2,
                json: Some(serde_json::json!({
                    "version": DAEMON_VERSION,
                    "daemon_online": false,
                    "passed": false,
                    "pipe": pipe_name,
                    "error": err.to_string(),
                })),
                text: None,
                stderr: None,
            };
        }
    };

    if recheck {
        if let Err(err) = client.call(&PipeRequest::RecheckNow { target_id: None }) {
            return CliOutput {
                exit_code: 2,
                json: Some(serde_json::json!({
                    "version": DAEMON_VERSION,
                    "daemon_online": true,
                    "passed": false,
                    "pipe": pipe_name,
                    "error": format!("recheck IPC error: {err}"),
                })),
                text: None,
                stderr: None,
            };
        }
    }

    match client.call(&PipeRequest::GetSnapshot) {
        Ok(PipeResponse::Snapshot { snapshot }) => {
            let passed = snapshot_is_check_passed(&snapshot);
            CliOutput {
                exit_code: if passed { 0 } else { 2 },
                json: Some(serde_json::json!({
                    "version": DAEMON_VERSION,
                    "daemon_online": true,
                    "passed": passed,
                    "lifecycle": snapshot.lifecycle,
                    "protection": snapshot.protection,
                    "preset": snapshot.preset,
                    "access_level": snapshot.access.level,
                    "last_error": snapshot.last_error,
                    "tripped": snapshot.tripped,
                    "checked_at": snapshot.checked_at,
                    "targets": snapshot.targets,
                })),
                text: None,
                stderr: None,
            }
        }
        Ok(PipeResponse::Error {
            code,
            message,
            receipt: _,
        }) => CliOutput {
            exit_code: 2,
            json: Some(serde_json::json!({
                "version": DAEMON_VERSION,
                "daemon_online": true,
                "passed": false,
                "error_code": code,
                "error": message,
            })),
            text: None,
            stderr: None,
        },
        Ok(other) => CliOutput {
            exit_code: 2,
            json: Some(serde_json::json!({
                "version": DAEMON_VERSION,
                "daemon_online": true,
                "passed": false,
                "error": format!("unexpected IPC response: {other:?}"),
            })),
            text: None,
            stderr: None,
        },
        Err(err) => CliOutput {
            exit_code: 2,
            json: Some(serde_json::json!({
                "version": DAEMON_VERSION,
                "daemon_online": false,
                "passed": false,
                "error": err.to_string(),
            })),
            text: None,
            stderr: None,
        },
    }
}

fn run_restore(
    pipe_name: &str,
    data_dir: &Path,
    timeout_ms: u32,
    offline_executor: &dyn RecoveryExecutor,
) -> CliOutput {
    #[cfg(all(windows, not(test)))]
    if crate::managed_runtime_win::machine_enrolled().unwrap_or(true) {
        return managed_error("Service-owned residential protection is enrolled. Legacy restoration cannot release it");
    }
    match PipeClient::connect(pipe_name, timeout_ms) {
        Ok(mut client) => {
            match client.call(&PipeRequest::DisarmAndRestoreFlowB {
                reason: Some("claudeguard-cli --restore".to_string()),
            }) {
                Ok(PipeResponse::Ack { receipt, snapshot }) => {
                    let verified = receipt
                        .as_ref()
                        .is_none_or(|r| r.status.is_verified_or_na());
                    let disarm_marked = verified
                        && snapshot
                            .as_ref()
                            .is_some_and(|s| s.lifecycle == crate::protocol::Lifecycle::Disarmed);
                    let err_msg = if verified {
                        None
                    } else {
                        Some(
                            receipt
                                .as_ref()
                                .and_then(|r| r.error.clone())
                                .unwrap_or_else(|| "Flow B verification failed".to_string()),
                        )
                    };
                    CliOutput {
                        exit_code: if verified { 0 } else { 1 },
                        json: Some(serde_json::json!({
                            "ok": verified,
                            "mode": "online_pipe",
                            "verified": verified,
                            "disarm_marked": disarm_marked,
                            "error": err_msg,
                            "receipt": receipt,
                            "lifecycle": snapshot.map(|s| s.lifecycle),
                        })),
                        text: None,
                        stderr: err_msg,
                    }
                }
                Ok(PipeResponse::Error {
                    code,
                    message,
                    receipt,
                }) => CliOutput {
                    exit_code: 1,
                    json: Some(serde_json::json!({
                        "ok": false,
                        "mode": "online_pipe",
                        "verified": false,
                        "error_code": code,
                        "error": message,
                        "receipt": receipt,
                    })),
                    text: None,
                    stderr: Some(message),
                },
                Ok(other) => CliOutput {
                    exit_code: 1,
                    json: Some(serde_json::json!({
                        "ok": false,
                        "mode": "online_pipe",
                        "verified": false,
                        "error": format!("unexpected IPC response: {other:?}"),
                    })),
                    text: None,
                    stderr: Some("unexpected IPC response".into()),
                },
                Err(err) if should_fallback_offline(&err) => {
                    run_offline_restore(data_dir, offline_executor, Some(err.to_string()))
                }
                Err(err) => CliOutput {
                    exit_code: 1,
                    json: Some(serde_json::json!({
                        "ok": false,
                        "mode": "online_pipe",
                        "verified": false,
                        "error": err.to_string(),
                    })),
                    text: None,
                    stderr: Some(err.to_string()),
                },
            }
        }
        Err(err) if should_fallback_offline(&err) => {
            run_offline_restore(data_dir, offline_executor, Some(err.to_string()))
        }
        Err(err) => CliOutput {
            exit_code: 1,
            json: Some(serde_json::json!({
                "ok": false,
                "mode": "online_pipe",
                "verified": false,
                "error": err.to_string(),
            })),
            text: None,
            stderr: Some(err.to_string()),
        },
    }
}

fn managed_error(message: &str) -> CliOutput {
    CliOutput {
        exit_code: 2,
        json: Some(serde_json::json!({"status":"error","message":message})),
        text: None,
        stderr: None,
    }
}

fn read_machine_marker() -> Result<bool, String> {
    #[cfg(windows)]
    {
        crate::managed_runtime_win::machine_enrolled()
    }
    #[cfg(not(windows))]
    {
        Err("Windows is required".into())
    }
}

fn run_managed_marker() -> CliOutput {
    match read_machine_marker() {
        Ok(enrolled) => CliOutput {
            exit_code: 0,
            json: Some(serde_json::json!({"enrolled":enrolled,"verified":true})),
            text: None,
            stderr: None,
        },
        Err(_) => CliOutput {
            exit_code: 2,
            json: Some(serde_json::json!({"enrolled":true,"verified":false})),
            text: None,
            stderr: None,
        },
    }
}

fn run_managed_status(pipe_name: &str, timeout_ms: u32) -> CliOutput {
    let enrolled = read_machine_marker().unwrap_or(true);
    match PipeClient::connect_managed(pipe_name, timeout_ms)
        .and_then(|mut c| c.call(&PipeRequest::GetManagedStatus))
    {
        Ok(PipeResponse::ManagedStatus { state }) => CliOutput {
            exit_code: 0,
            json: Some(
                serde_json::json!({"daemon_online":true,"machine_enrolled":enrolled,"state":state}),
            ),
            text: None,
            stderr: None,
        },
        _ => CliOutput {
            exit_code: 2,
            json: Some(
                serde_json::json!({"daemon_online":false,"machine_enrolled":enrolled,"state":{"enrolled":enrolled,"phase":"offline","blocked_verified":false,"core_verified":false,"proxy_port":17890,"message":"The protection service is offline. Protection must be verified before use"}}),
            ),
            text: None,
            stderr: None,
        },
    }
}

pub fn parse_managed_input(bytes: &[u8]) -> Result<PipeRequest, String> {
    if bytes.is_empty() || bytes.len() > crate::ipc_pipe::MAX_REQUEST_FRAME_BYTES {
        return Err("Guarded request input exceeds the allowed size".into());
    }
    let request: PipeRequest =
        serde_json::from_slice(bytes).map_err(|_| "Invalid guarded request input".to_string())?;
    if !matches!(
        request,
        PipeRequest::GetManagedStatus
            | PipeRequest::PrepareManagedLaunch { .. }
            | PipeRequest::GuardedBegin { .. }
            | PipeRequest::GuardedApply { .. }
            | PipeRequest::GuardedCommit { .. }
            | PipeRequest::GuardedCancel { .. }
            | PipeRequest::SaveFeishuConfig { .. }
            | PipeRequest::TestFeishu { .. }
    ) {
        return Err(
            "This CLI mode accepts only guarded configuration and notification requests".into(),
        );
    }
    Ok(request)
}

fn run_managed_request(pipe_name: &str, timeout_ms: u32, bytes: &[u8]) -> CliOutput {
    let request = match parse_managed_input(bytes) {
        Ok(req) => req,
        Err(error) => return managed_error(&error),
    };
    match PipeClient::connect_managed(pipe_name, timeout_ms).and_then(|mut c| c.call(&request)) {
        Ok(response) => {
            let success = !matches!(&response, PipeResponse::Error { .. })
                && !matches!(&response,PipeResponse::GuardedHold{receipt} if !receipt.blocked||!receipt.cancelled);
            CliOutput {
                exit_code: if success { 0 } else { 2 },
                json: serde_json::to_value(response).ok(),
                text: None,
                stderr: None,
            }
        }
        Err(_) => managed_error(
            "The protection service did not confirm this request. Keep protected applications held",
        ),
    }
}

pub fn parse_approval_input(bytes: &[u8], configure: bool) -> Result<PipeRequest, String> {
    let request = parse_managed_input(bytes)?;
    crate::managed_admin::validate_input(&request)?;
    if configure != matches!(request, PipeRequest::GuardedBegin { .. }) {
        return Err("Invalid administrator-approved operation".into());
    }
    Ok(request)
}

fn run_approval_request(bytes: &[u8], configure: bool) -> CliOutput {
    let request = match parse_approval_input(bytes, configure) {
        Ok(request) => request,
        Err(_) => return managed_error("Invalid administrator-approved input"),
    };
    #[cfg(windows)]
    let result = crate::managed_admin_win::request_approval(&request);
    #[cfg(not(windows))]
    let result: Result<PipeResponse, String> = {
        let _ = request;
        Err("Windows is required".into())
    };
    match result {
        Ok(response) => CliOutput {
            exit_code: if matches!(response, PipeResponse::Error { .. }) { 2 } else { 0 },
            json: serde_json::to_value(response).ok(), text: None, stderr: None,
        },
        Err(_) => managed_error("Administrator approval was cancelled or the operation was not confirmed. Keep protected applications held"),
    }
}

fn run_managed_launch(bytes: &[u8]) -> CliOutput {
    #[cfg(windows)]
    {
        match crate::managed_launch_win::launch(bytes) {
            Ok(value) => CliOutput {
                exit_code: if value.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                    0
                } else {
                    2
                },
                json: Some(value),
                text: None,
                stderr: None,
            },
            Err(message) => managed_error(&message),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = bytes;
        managed_error("Managed application isolation requires Windows")
    }
}

fn should_fallback_offline(err: &PipeError) -> bool {
    matches!(
        err,
        PipeError::NotFound(_)
            | PipeError::BusyTimeout(_)
            | PipeError::Disconnected
            | PipeError::UnsupportedPlatform
    )
}

fn is_cli_elevated() -> bool {
    cg_platform::access_win::is_elevated().unwrap_or(true)
}

fn run_offline_restore(
    data_dir: &Path,
    offline_executor: &dyn RecoveryExecutor,
    pipe_note: Option<String>,
) -> CliOutput {
    run_offline_restore_with_env(data_dir, offline_executor, pipe_note, || {
        cg_platform::leak_shield_win::clear_leak_shield().map_err(|err| err.to_string())?;
        crate::diagnostics::rollback_env_alignment(data_dir).map(|_| ())
    })
}

fn run_offline_restore_with_env(
    data_dir: &Path,
    offline_executor: &dyn RecoveryExecutor,
    pipe_note: Option<String>,
    restore_env: impl FnOnce() -> Result<(), String>,
) -> CliOutput {
    let store = JournalStore::new(data_dir);
    let report = journal::heal_offline(&store, offline_executor);
    let strict_cleanup = offline_executor.clear_strict_egress_rules();
    let strict_cleanup_err = strict_cleanup.as_ref().err().cloned();
    let env_rollback_err = restore_env().err();
    let verified = report.verified && strict_cleanup_err.is_none();

    let mut disarm_marked = false;
    let mut disarm_error = None;

    if report.ok && verified && env_rollback_err.is_none() {
        match disarm::mark_disarmed(data_dir, "claudeguard-cli --restore (offline)") {
            Ok(()) => disarm_marked = true,
            Err(err) => disarm_error = Some(err),
        }
    }

    let ok = report.ok && verified && env_rollback_err.is_none() && disarm_error.is_none();
    let elevated = is_cli_elevated();
    let elevation_hint = if !ok && !elevated {
        Some(
            "离线清理防火墙规则或还原系统设置需要管理员权限，请以管理员身份重新运行 `claudeguard-cli --restore` (Administrator privileges required: please re-run `claudeguard-cli --restore` in an elevated terminal).".to_string(),
        )
    } else {
        None
    };

    let stderr = if ok {
        None
    } else {
        let base_err = disarm_error
            .clone()
            .or_else(|| strict_cleanup_err.clone())
            .or_else(|| env_rollback_err.clone())
            .unwrap_or_else(|| report.summary.clone());
        Some(match &elevation_hint {
            Some(hint) => format!("{base_err}\n{hint}"),
            None => base_err,
        })
    };

    CliOutput {
        exit_code: if ok { 0 } else { 1 },
        json: Some(serde_json::json!({
            "ok": ok,
            "mode": "offline_wal",
            "verified": verified,
            "elevated": elevated,
            "elevation_hint": elevation_hint,
            "env_rollback_error": env_rollback_err,
            "strict_cleanup_error": strict_cleanup_err,
            "strict_rules_removed": strict_cleanup.ok(),
            "disarm_marked": disarm_marked,
            "disarm_error": disarm_error,
            "pipe_fallback_reason": pipe_note,
            "data_dir": data_dir.display().to_string(),
            "report": report,
        })),
        text: None,
        stderr,
    }
}

fn run_status(pipe_name: &str, data_dir: &Path, timeout_ms: u32) -> CliOutput {
    let service_state = service_win::query_service_status()
        .map(|s| serde_json::to_value(s).unwrap_or_else(|_| serde_json::json!("unknown")))
        .unwrap_or_else(|e| serde_json::json!({"error": e}));

    let store = JournalStore::new(data_dir);
    let journal_state = match store.load() {
        LoadedJournal::NotFound => serde_json::json!({"state": "clean"}),
        LoadedJournal::Uncommitted(j) => serde_json::json!({
            "state": "uncommitted",
            "tx_id": j.tx_id,
            "epoch": j.epoch,
            "kind": j.kind,
        }),
        LoadedJournal::Committed(j) => serde_json::json!({
            "state": "committed_active",
            "tx_id": j.tx_id,
            "epoch": j.epoch,
            "kind": j.kind,
        }),
        LoadedJournal::Corrupt(err) => serde_json::json!({"state": "corrupt", "error": err}),
        LoadedJournal::Unreadable(err) => serde_json::json!({"state": "unreadable", "error": err}),
    };

    let disarm_marker = disarm::read_disarmed(data_dir).ok().flatten();

    match PipeClient::connect(pipe_name, timeout_ms)
        .and_then(|mut client| client.call(&PipeRequest::GetSnapshot))
    {
        Ok(PipeResponse::Snapshot { snapshot }) => CliOutput {
            exit_code: 0,
            json: Some(serde_json::json!({
                "version": DAEMON_VERSION,
                "daemon_online": true,
                "pipe": pipe_name,
                "data_dir": data_dir.display().to_string(),
                "service_state": service_state,
                "journal": journal_state,
                "disarmed": disarm_marker,
                "snapshot": snapshot,
            })),
            text: None,
            stderr: None,
        },
        Ok(other) => CliOutput {
            exit_code: 1,
            json: Some(serde_json::json!({
                "version": DAEMON_VERSION,
                "daemon_online": false,
                "pipe": pipe_name,
                "data_dir": data_dir.display().to_string(),
                "service_state": service_state,
                "journal": journal_state,
                "disarmed": disarm_marker,
                "error": format!("unexpected response: {other:?}"),
            })),
            text: None,
            stderr: None,
        },
        Err(err) => CliOutput {
            exit_code: 1,
            json: Some(serde_json::json!({
                "version": DAEMON_VERSION,
                "daemon_online": false,
                "pipe": pipe_name,
                "data_dir": data_dir.display().to_string(),
                "service_state": service_state,
                "journal": journal_state,
                "disarmed": disarm_marker,
                "error": err.to_string(),
            })),
            text: None,
            stderr: None,
        },
    }
}

/// Convenience entrypoint used by `src/bin/claudeguard-cli.rs`.
pub fn run_from_env(offline_executor: &dyn RecoveryExecutor) -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out = run_cli_with_executor(&args, None, None, offline_executor);
    if let Some(json) = out.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json).unwrap_or_else(|_| "{}".to_string())
        );
    } else if let Some(text) = out.text {
        print!("{text}");
        if !text.ends_with('\n') {
            println!();
        }
    }
    if let Some(err) = out.stderr {
        eprintln!("{err}");
    }
    out.exit_code
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn approval_modes_are_exclusive_and_cannot_redirect_authority() {
        let args = |values: &[&str]| values.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        for mode in ["--managed-configure", "--managed-admin-request"] {
            assert!(parse_args(&args(&[mode])).is_ok());
            for extra in [
                vec!["--pipe", "other"],
                vec!["--data-dir", r"C:\Other"],
                vec!["--recheck"],
                vec!["--restore"],
                vec!["--managed-launch"],
            ] {
                let mut values = vec![mode];
                values.extend(extra);
                assert!(parse_args(&args(&values)).is_err());
                let mut reversed = values[1..].to_vec();
                reversed.push(mode);
                assert!(parse_args(&args(&reversed)).is_err());
            }
        }
        let endpoint = format!(r"\\.\pipe\BettBoxAI-Approval-{}", "a".repeat(32));
        assert!(parse_args(&args(&[
            "--managed-admin-helper",
            "--approval-pipe",
            &endpoint,
            "--parent-pid",
            "1234"
        ]))
        .is_ok());
        for values in [
            vec!["--managed-admin-helper"],
            vec!["--managed-status", "--approval-pipe", &endpoint],
            vec![
                "--managed-admin-helper",
                "--approval-pipe",
                &endpoint,
                "--parent-pid",
                "0",
            ],
            vec![
                "--managed-admin-helper",
                "--approval-pipe",
                &endpoint,
                "--parent-pid",
                "1234",
                "--restore",
            ],
        ] {
            assert!(parse_args(&args(&values)).is_err());
        }
    }

    #[test]
    fn elevated_ui_input_cannot_be_a_legacy_or_partial_transaction() {
        for bytes in [
            br#"{"op":"get_managed_status"}"#.as_slice(),
            br#"{"op":"disarm_and_restore_flow_b"}"#,
            br#"{"op":"prepare_managed_launch","program_path":"C:\\Apps\\agent.exe"}"#,
        ] {
            assert!(parse_approval_input(bytes, false).is_err());
            assert!(parse_approval_input(bytes, true).is_err());
        }
        assert!(parse_approval_input(br#"{"op":"test_feishu"}"#, false).is_ok());
        assert!(parse_approval_input(br#"{"op":"test_feishu"}"#, true).is_err());
    }
    #[test]
    fn managed_launch_mode_cannot_redirect_the_service_or_journal() {
        let args = |values: &[&str]| values.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_args(&args(&["--managed-launch"])).unwrap().command,
            CliCommand::ManagedLaunch
        );
        for extra in [
            vec!["--pipe", "other"],
            vec!["--data-dir", r"C:\Other"],
            vec!["--recheck"],
        ] {
            let mut values = vec!["--managed-launch"];
            values.extend(extra);
            assert!(parse_args(&args(&values)).is_err());
        }
    }
    use crate::engine_runtime::ProbeRunner;
    use crate::journal::tests::{MockRecoveryExecutor, MockRecoveryState};
    use crate::journal::{BaselineState, PlannedStep, TxKind, WalAction};
    use crate::protocol::{
        AccessEvidence, AccessLevel, Config, Lifecycle, ProbeResult, ProtectionState, Target,
        TargetState,
    };
    use crate::service_win::{DaemonConfig, DaemonRuntime, ShutdownPolicy, StopBehavior};
    use cg_platform::{PlatformDriver, UnsupportedPlatformDriver};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;

    static CLI_PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

    fn test_pipe() -> String {
        let n = CLI_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        format!(r"\\.\pipe\BettBoxAIGuardV1-cli-{}-{n}", std::process::id())
    }

    struct SwitchableProbeRunner {
        pass: Arc<AtomicBool>,
    }

    impl ProbeRunner for SwitchableProbeRunner {
        fn inspect_and_probe(
            &self,
            _driver: &dyn PlatformDriver,
            _cfg: &Config,
            cfg_rev: u64,
            targets: &[Target],
            _enforce_access_path: bool,
            _skip_network_probes: bool,
            now_secs: u64,
        ) -> (AccessEvidence, Vec<(String, ProbeResult)>) {
            let passing = self.pass.load(Ordering::Acquire);
            let access = AccessEvidence {
                level: AccessLevel::Tun,
                observed_at: now_secs,
                revision: cfg_rev,
                note: "test tun".into(),
                ..AccessEvidence::default()
            };
            let results = targets
                .iter()
                .filter(|t| t.enabled)
                .map(|t| {
                    let probe = if passing {
                        ProbeResult {
                            reachable: true,
                            status: Some(200),
                            ip: Some("198.51.100.98".into()),
                            country: Some("US".into()),
                            raw_region: Some("US".into()),
                            colo: Some("SJC".into()),
                            city: None,
                            latency_ms: 25,
                            parsed_as: "trace".into(),
                            detail: "ok".into(),
                        }
                    } else {
                        ProbeResult {
                            reachable: true,
                            status: Some(200),
                            ip: Some("203.0.113.45".into()),
                            country: Some("CN".into()),
                            raw_region: Some("CN".into()),
                            colo: None,
                            city: None,
                            latency_ms: 80,
                            parsed_as: "trace".into(),
                            detail: "region mismatch".into(),
                        }
                    };
                    (t.id.clone(), probe)
                })
                .collect();
            (access, results)
        }
    }

    fn valid_test_config() -> Config {
        let mut cfg = Config {
            first_run: false,
            enforce_access_path: false,
            trip_threshold: 1,
            ..Default::default()
        };
        for target in &mut cfg.targets {
            target.expect_regions = vec!["US".into()];
        }
        cfg
    }

    #[test]
    fn offline_restore_verifies_strict_cleanup_before_disarming() {
        for fail_cleanup in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let executor = MockRecoveryExecutor::new(MockRecoveryState {
                fail_strict_cleanup: fail_cleanup,
                strict_egress_rules: vec!["BettBoxAI-StrictEgress-test".into()],
                ..Default::default()
            });
            let output = run_offline_restore_with_env(dir.path(), &executor, None, || Ok(()));
            assert_eq!(output.exit_code, i32::from(fail_cleanup));
            let json = output.json.unwrap();
            assert_eq!(json["ok"], !fail_cleanup);
            assert_eq!(json["verified"], !fail_cleanup);
            assert_eq!(json["disarm_marked"], !fail_cleanup);
            assert_eq!(
                executor
                    .state
                    .lock()
                    .unwrap()
                    .strict_egress_rules
                    .is_empty(),
                !fail_cleanup
            );
            assert_eq!(
                disarm::read_disarmed(dir.path()).unwrap().is_some(),
                !fail_cleanup
            );
            assert_eq!(
                executor
                    .state
                    .lock()
                    .unwrap()
                    .calls
                    .iter()
                    .filter(|call| call.as_str() == "clear_strict_egress_rules")
                    .count(),
                1
            );
            if fail_cleanup {
                assert!(output.stderr.unwrap().contains("strict-egress"));
                assert!(json["strict_cleanup_error"].is_string());
            }
        }
    }

    #[test]
    fn ordinary_wal_heal_never_clears_strict_egress() {
        let dir = tempfile::tempdir().unwrap();
        let executor = MockRecoveryExecutor::new(MockRecoveryState {
            strict_egress_rules: vec!["BettBoxAI-StrictEgress-test".into()],
            ..Default::default()
        });
        let report = journal::heal_offline(&JournalStore::new(dir.path()), &executor);
        assert!(report.ok && report.verified);
        assert_eq!(executor.state.lock().unwrap().strict_egress_rules.len(), 1);
        assert!(!executor
            .state
            .lock()
            .unwrap()
            .calls
            .iter()
            .any(|call| call == "clear_strict_egress_rules"));
    }

    #[test]
    fn cli_check_returns_0_on_pass_and_2_on_fail_or_offline() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = test_pipe();
        let exec = Arc::new(MockRecoveryExecutor::new(MockRecoveryState::default()));
        let driver: Arc<dyn PlatformDriver> = Arc::new(UnsupportedPlatformDriver::default());
        let pass_flag = Arc::new(AtomicBool::new(true));
        let runner: Arc<dyn ProbeRunner> = Arc::new(SwitchableProbeRunner {
            pass: pass_flag.clone(),
        });

        // Offline daemon => exit code 2.
        let offline_out = run_cli_with_executor(
            &["--check".into(), "--timeout-ms".into(), "100".into()],
            Some(&pipe),
            Some(dir.path()),
            &*exec,
        );
        assert_eq!(offline_out.exit_code, 2);
        assert_eq!(offline_out.json.unwrap()["passed"], false);

        let rt = DaemonRuntime::start(
            DaemonConfig {
                pipe_name: pipe.clone(),
                data_dir: dir.path().to_path_buf(),
                shutdown_policy: ShutdownPolicy::default(),
                service_mode: false,
                enable_background_loop: false,
            },
            driver,
            runner,
            exec.clone(),
        )
        .unwrap();

        // Unconfigured => exit code 2.
        let uncfg_out =
            run_cli_with_executor(&["--check".into()], Some(&pipe), Some(dir.path()), &*exec);
        assert_eq!(uncfg_out.exit_code, 2);

        // Complete onboarding with valid config, then RecheckNow => Pass (exit 0).
        let mut client = PipeClient::connect(&pipe, 2000).unwrap();
        let resp = client
            .call(&PipeRequest::CompleteOnboarding {
                config: valid_test_config(),
            })
            .unwrap();
        assert!(matches!(resp, PipeResponse::Ack { .. }));
        drop(client);

        let pass_out = run_cli_with_executor(
            &["--check".into(), "--recheck".into()],
            Some(&pipe),
            Some(dir.path()),
            &*exec,
        );
        assert_eq!(pass_out.exit_code, 0);
        let pass_json = pass_out.json.unwrap();
        assert_eq!(pass_json["passed"], true);
        assert_eq!(pass_json["lifecycle"], serde_json::json!("armed"));

        // Flip probe to mismatching region and recheck => fails check (exit 2).
        pass_flag.store(false, Ordering::Release);
        let fail_out = run_cli_with_executor(
            &["--check".into(), "--recheck".into()],
            Some(&pipe),
            Some(dir.path()),
            &*exec,
        );
        assert_eq!(fail_out.exit_code, 2);
        assert_eq!(fail_out.json.unwrap()["passed"], false);

        // Unverified target also fails check via snapshot.
        rt.coordinator().update_snapshot(|s| {
            s.protection = ProtectionState::Monitoring;
            for t in &mut s.targets {
                t.state = TargetState::Pass;
            }
            if let Some(first) = s.targets.iter_mut().find(|t| t.id == "claude") {
                first.state = TargetState::Unverified;
            }
        });
        let unverified_out =
            run_cli_with_executor(&["--check".into()], Some(&pipe), Some(dir.path()), &*exec);
        assert_eq!(unverified_out.exit_code, 2);
        assert_eq!(unverified_out.json.unwrap()["passed"], false);

        // Status returns exit 0 while online.
        let status_out =
            run_cli_with_executor(&["--status".into()], Some(&pipe), Some(dir.path()), &*exec);
        assert_eq!(status_out.exit_code, 0);
        assert_eq!(status_out.json.unwrap()["daemon_online"], true);

        rt.shutdown_graceful(StopBehavior::RunFlowBCleanup).unwrap();
    }

    #[test]
    fn cli_restore_works_online_via_pipe_and_falls_back_to_offline_wal_when_down() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = test_pipe();

        // 1) Offline WAL fallback when daemon pipe does not exist.
        let store = JournalStore::new(dir.path());
        store
            .begin_tx(
                12,
                TxKind::GlobalCut,
                vec![PlannedStep {
                    step_id: 1,
                    description: "global cut".into(),
                    action: WalAction::GlobalFirewallCut {
                        rule_name: "BettBoxAI-Guard Cut All".into(),
                    },
                }],
                BaselineState::default(),
            )
            .unwrap();
        let exec = Arc::new(MockRecoveryExecutor::new(MockRecoveryState {
            firewall_rules: vec!["BettBoxAI-Guard Cut All".into()],
            ..Default::default()
        }));

        let offline_restore = run_cli_with_executor(
            &["--restore".into(), "--timeout-ms".into(), "100".into()],
            Some(&pipe),
            Some(dir.path()),
            &*exec,
        );
        assert_eq!(offline_restore.exit_code, 0);
        let json = offline_restore.json.unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["mode"], "offline_wal");
        assert_eq!(json["verified"], true);
        assert!(!store.path().exists());
        assert!(exec.state.lock().unwrap().firewall_rules.is_empty());
        assert!(disarm::read_disarmed(dir.path()).unwrap().is_some());

        // Clear disarm marker, then test online --restore via Named Pipe.
        disarm::clear_disarmed(dir.path()).unwrap();
        let driver: Arc<dyn PlatformDriver> = Arc::new(UnsupportedPlatformDriver::default());
        let runner: Arc<dyn ProbeRunner> = Arc::new(SwitchableProbeRunner {
            pass: Arc::new(AtomicBool::new(true)),
        });

        let rt = DaemonRuntime::start(
            DaemonConfig {
                pipe_name: pipe.clone(),
                data_dir: dir.path().to_path_buf(),
                shutdown_policy: ShutdownPolicy::default(),
                service_mode: false,
                enable_background_loop: false,
            },
            driver,
            runner,
            exec.clone(),
        )
        .unwrap();

        let mut client = PipeClient::connect(&pipe, 2000).unwrap();
        assert!(matches!(
            client
                .call(&PipeRequest::CompleteOnboarding {
                    config: valid_test_config(),
                })
                .unwrap(),
            PipeResponse::Ack { .. }
        ));
        drop(client);

        // Simulate a managed firewall rule present during runtime so online Flow B has cleanup work to verify.
        exec.state
            .lock()
            .unwrap()
            .firewall_rules
            .push("BettBoxAI-Guard Block Out (claude)".into());

        let online_restore =
            run_cli_with_executor(&["--restore".into()], Some(&pipe), Some(dir.path()), &*exec);
        assert_eq!(online_restore.exit_code, 0);
        let online_json = online_restore.json.unwrap();
        assert_eq!(online_json["mode"], "online_pipe");
        assert_eq!(online_json["ok"], true);
        assert_eq!(rt.coordinator().snapshot().lifecycle, Lifecycle::Disarmed);
        assert!(exec.state.lock().unwrap().firewall_rules.is_empty());
        assert!(should_fallback_offline(&PipeError::Disconnected));

        rt.shutdown_graceful(StopBehavior::PreserveFailClosed)
            .unwrap();
    }
}
