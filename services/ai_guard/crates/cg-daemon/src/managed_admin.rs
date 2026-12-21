//! Restricted elevated configuration transactions for the ordinary-user UI.

use cg_protocol::{
    ErrorCode, GuardedConfigPhase, GuardedConfigReceipt, GuardedConfigRequest, PipeRequest,
    PipeResponse,
};

fn failed() -> PipeResponse {
    PipeResponse::Error {
        code: ErrorCode::IoFailed,
        message:
            "Administrator-approved operation was not confirmed. Keep protected applications held"
                .into(),
        receipt: None,
    }
}

fn matches_receipt(
    receipt: &GuardedConfigReceipt,
    request: &GuardedConfigRequest,
    phase: GuardedConfigPhase,
    identity: Option<&GuardedConfigReceipt>,
) -> bool {
    receipt.request_id == request.id
        && receipt.digest == request.digest
        && receipt.phase == phase
        && !receipt.service_boot_id.is_empty()
        && receipt.generation > 0
        && identity.is_none_or(|previous| {
            receipt.service_boot_id == previous.service_boot_id
                && receipt.generation == previous.generation
        })
}

fn verified_hold(response: &PipeResponse, request_id: &str) -> bool {
    matches!(response, PipeResponse::GuardedHold { receipt }
        if receipt.request_id == request_id
            && !receipt.service_boot_id.is_empty()
            && receipt.cancelled
            && receipt.blocked)
}

/// Validates the small allowlist before any administrator prompt or service call.
pub fn validate_input(request: &PipeRequest) -> Result<(), String> {
    match request {
        PipeRequest::GuardedBegin { request } => crate::managed_config::validate_request(request),
        PipeRequest::GuardedCancel { request_id }
            if request_id.len() == 64
                && request_id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            Ok(())
        }
        PipeRequest::SaveFeishuConfig {
            webhook, secret, ..
        }
        | PipeRequest::TestFeishu { webhook, secret }
            if webhook.as_ref().is_none_or(|v| v.len() <= 4096)
                && secret.as_ref().is_none_or(|v| v.len() <= 4096) =>
        {
            Ok(())
        }
        _ => Err("Unsupported administrator-approved operation".into()),
    }
}

/// Executes only a complete configuration transaction, a hold, or notification settings.
/// Transport errors and service diagnostics are deliberately excluded from the output.
pub fn execute(
    request: &PipeRequest,
    mut call: impl FnMut(&PipeRequest) -> Result<PipeResponse, String>,
) -> PipeResponse {
    if validate_input(request).is_err() {
        return failed();
    }
    match request {
        PipeRequest::GuardedBegin { request } => {
            let transaction = (|| {
                let PipeResponse::GuardedReceipt { receipt: blocked } =
                    call(&PipeRequest::GuardedBegin {
                        request: request.clone(),
                    })
                    .ok()?
                else {
                    return None;
                };
                if !matches_receipt(&blocked, request, GuardedConfigPhase::Blocked, None) {
                    return None;
                }
                let PipeResponse::GuardedReceipt { receipt: applied } =
                    call(&PipeRequest::GuardedApply {
                        receipt: blocked.clone(),
                    })
                    .ok()?
                else {
                    return None;
                };
                if !matches_receipt(
                    &applied,
                    request,
                    GuardedConfigPhase::Applied,
                    Some(&blocked),
                ) {
                    return None;
                }
                let PipeResponse::GuardedReceipt { receipt: committed } =
                    call(&PipeRequest::GuardedCommit { receipt: applied }).ok()?
                else {
                    return None;
                };
                matches_receipt(
                    &committed,
                    request,
                    GuardedConfigPhase::Committed,
                    Some(&blocked),
                )
                .then_some(PipeResponse::GuardedReceipt { receipt: committed })
            })();
            transaction.unwrap_or_else(|| {
                call(&PipeRequest::GuardedCancel {
                    request_id: request.id.clone(),
                })
                .ok()
                .filter(|response| verified_hold(response, &request.id))
                .unwrap_or_else(failed)
            })
        }
        PipeRequest::GuardedCancel { request_id } => call(request)
            .ok()
            .filter(|response| verified_hold(response, request_id))
            .unwrap_or_else(failed),
        PipeRequest::SaveFeishuConfig { .. } | PipeRequest::TestFeishu { .. } => call(request)
            .ok()
            .filter(|response| matches!(response, PipeResponse::Ack { .. }))
            .map(|_| PipeResponse::Ack {
                receipt: None,
                snapshot: None,
            })
            .unwrap_or_else(failed),
        _ => failed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cg_protocol::{GuardedConfigPhase, GuardedConfigReceipt, GuardedConfigRequest};

    fn request() -> GuardedConfigRequest {
        let mut value = GuardedConfigRequest {
            id: "a".repeat(64),
            candidate_json: "{}".into(),
            expected_ip: "8.8.8.8".into(),
            program_paths: vec![r"C:\Apps\Agent\agent.exe".into()],
            digest: String::new(),
        };
        value.digest = crate::managed_config::request_digest(&value).unwrap();
        value
    }
    fn receipt(request: &GuardedConfigRequest, phase: GuardedConfigPhase) -> PipeResponse {
        PipeResponse::GuardedReceipt {
            receipt: GuardedConfigReceipt {
                request_id: request.id.clone(),
                digest: request.digest.clone(),
                service_boot_id: "boot".into(),
                generation: 7,
                phase,
            },
        }
    }
    fn hold(request: &GuardedConfigRequest) -> PipeResponse {
        PipeResponse::GuardedHold {
            receipt: cg_protocol::GuardedConfigHoldReceipt {
                request_id: request.id.clone(),
                service_boot_id: "boot".into(),
                cancelled: true,
                blocked: true,
            },
        }
    }

    #[test]
    fn configuration_uses_one_ordered_block_apply_commit_transaction() {
        let value = request();
        let mut phases = Vec::new();
        let result = execute(
            &PipeRequest::GuardedBegin {
                request: value.clone(),
            },
            |input| {
                let phase = match input {
                    PipeRequest::GuardedBegin { .. } => GuardedConfigPhase::Blocked,
                    PipeRequest::GuardedApply { .. } => GuardedConfigPhase::Applied,
                    PipeRequest::GuardedCommit { .. } => GuardedConfigPhase::Committed,
                    _ => panic!("Unexpected elevated request"),
                };
                phases.push(phase);
                Ok(receipt(&value, phase))
            },
        );
        assert_eq!(
            phases,
            vec![
                GuardedConfigPhase::Blocked,
                GuardedConfigPhase::Applied,
                GuardedConfigPhase::Committed
            ]
        );
        assert_eq!(result, receipt(&value, GuardedConfigPhase::Committed));
    }

    #[test]
    fn every_transport_failure_attempts_a_verified_hold() {
        for failed in 0..3 {
            let value = request();
            let mut stage = 0;
            let mut cancelled = false;
            let result = execute(
                &PipeRequest::GuardedBegin {
                    request: value.clone(),
                },
                |input| {
                    if matches!(input, PipeRequest::GuardedCancel { request_id } if request_id == &value.id)
                    {
                        cancelled = true;
                        return Ok(hold(&value));
                    }
                    let current = stage;
                    stage += 1;
                    if current == failed {
                        return Err("private credential in transport failure".into());
                    }
                    Ok(receipt(
                        &value,
                        [
                            GuardedConfigPhase::Blocked,
                            GuardedConfigPhase::Applied,
                            GuardedConfigPhase::Committed,
                        ][current],
                    ))
                },
            );
            assert!(cancelled);
            assert_eq!(result, hold(&value));
        }
    }

    #[test]
    fn changed_receipt_identity_never_reaches_commit() {
        for changed in 0..6 {
            let value = request();
            let mut committed = false;
            let result = execute(
                &PipeRequest::GuardedBegin {
                    request: value.clone(),
                },
                |input| match input {
                    PipeRequest::GuardedBegin { .. } => {
                        Ok(receipt(&value, GuardedConfigPhase::Blocked))
                    }
                    PipeRequest::GuardedApply { .. } => {
                        let PipeResponse::GuardedReceipt { mut receipt } =
                            receipt(&value, GuardedConfigPhase::Applied)
                        else {
                            unreachable!()
                        };
                        match changed {
                            0 => receipt.request_id = "b".repeat(64),
                            1 => receipt.digest = "b".repeat(64),
                            2 => receipt.service_boot_id = "other".into(),
                            3 => receipt.generation += 1,
                            4 => receipt.phase = GuardedConfigPhase::Committed,
                            5 => receipt.generation = 0,
                            _ => unreachable!(),
                        };
                        Ok(PipeResponse::GuardedReceipt { receipt })
                    }
                    PipeRequest::GuardedCommit { .. } => {
                        committed = true;
                        Ok(receipt(&value, GuardedConfigPhase::Committed))
                    }
                    PipeRequest::GuardedCancel { .. } => Ok(hold(&value)),
                    _ => panic!("Unexpected elevated request"),
                },
            );
            assert!(!committed);
            assert_eq!(result, hold(&value));
        }
    }

    #[test]
    fn invalid_configuration_does_not_contact_the_service() {
        let mut value = request();
        value.digest = "b".repeat(64);
        let result = execute(&PipeRequest::GuardedBegin { request: value }, |_| {
            panic!("Invalid input reached service")
        });
        assert!(matches!(result, PipeResponse::Error { .. }));
    }

    #[test]
    fn unconfirmed_cancellation_is_an_error_with_no_private_details() {
        let value = request();
        for invalid_hold in 0..4 {
            let response = execute(
                &PipeRequest::GuardedBegin {
                    request: value.clone(),
                },
                |input| {
                    if !matches!(input, PipeRequest::GuardedCancel { .. }) {
                        return Err("private test secret".into());
                    }
                    let PipeResponse::GuardedHold { mut receipt } = hold(&value) else {
                        unreachable!()
                    };
                    match invalid_hold {
                        0 => receipt.cancelled = false,
                        1 => receipt.blocked = false,
                        2 => receipt.request_id.clear(),
                        3 => receipt.service_boot_id.clear(),
                        _ => unreachable!(),
                    };
                    Ok(PipeResponse::GuardedHold { receipt })
                },
            );
            assert!(matches!(response, PipeResponse::Error { .. }));
            assert!(!serde_json::to_string(&response)
                .unwrap()
                .contains("private test secret"));
        }
    }

    #[test]
    fn the_elevated_entry_rejects_arbitrary_requests() {
        for input in [
            PipeRequest::GetManagedStatus,
            PipeRequest::GetSnapshot,
            PipeRequest::PrepareManagedLaunch {
                program_path: r"C:\Apps\agent.exe".into(),
            },
            PipeRequest::GuardedApply {
                receipt: match receipt(&request(), GuardedConfigPhase::Blocked) {
                    PipeResponse::GuardedReceipt { receipt } => receipt,
                    _ => unreachable!(),
                },
            },
        ] {
            assert!(matches!(
                execute(&input, |_| panic!("Unrestricted request reached service")),
                PipeResponse::Error { .. }
            ));
        }
    }

    #[test]
    fn allowed_notification_and_hold_requests_are_forwarded_once() {
        for input in [
            PipeRequest::TestFeishu {
                webhook: None,
                secret: None,
            },
            PipeRequest::GuardedCancel {
                request_id: "a".repeat(64),
            },
        ] {
            let mut count = 0;
            let _ = execute(&input, |_| {
                count += 1;
                Ok(PipeResponse::Ack {
                    receipt: None,
                    snapshot: None,
                })
            });
            assert_eq!(count, 1);
        }
    }

    #[test]
    fn notification_reply_cannot_export_an_unrelated_snapshot() {
        let response = execute(
            &PipeRequest::TestFeishu {
                webhook: None,
                secret: None,
            },
            |_| {
                Ok(PipeResponse::Ack {
                    receipt: None,
                    snapshot: Some(Box::new(cg_protocol::GuardSnapshot::default())),
                })
            },
        );
        assert_eq!(
            response,
            PipeResponse::Ack {
                receipt: None,
                snapshot: None
            }
        );
    }

    #[test]
    fn a_wrong_first_or_final_receipt_requires_a_verified_cancel() {
        for failed_phase in [GuardedConfigPhase::Blocked, GuardedConfigPhase::Committed] {
            let value = request();
            let mut cancelled = false;
            let response = execute(
                &PipeRequest::GuardedBegin {
                    request: value.clone(),
                },
                |input| {
                    let phase = match input {
                        PipeRequest::GuardedBegin { .. } => GuardedConfigPhase::Blocked,
                        PipeRequest::GuardedApply { .. } => GuardedConfigPhase::Applied,
                        PipeRequest::GuardedCommit { .. } => GuardedConfigPhase::Committed,
                        PipeRequest::GuardedCancel { .. } => {
                            cancelled = true;
                            return Ok(hold(&value));
                        }
                        _ => unreachable!(),
                    };
                    let PipeResponse::GuardedReceipt { mut receipt } = receipt(&value, phase)
                    else {
                        unreachable!()
                    };
                    if phase == failed_phase {
                        receipt.digest = "b".repeat(64);
                    }
                    Ok(PipeResponse::GuardedReceipt { receipt })
                },
            );
            assert!(cancelled);
            assert_eq!(response, hold(&value));
        }
    }
}
