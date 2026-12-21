//! Credential-redacted contract for the service-owned residential runtime.
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardedConfigRequest {
    pub id: String,
    pub candidate_json: String,
    pub expected_ip: String,
    pub program_paths: Vec<String>,
    pub digest: String,
}

impl std::fmt::Debug for GuardedConfigRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GuardedConfigRequest(<redacted>)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardedConfigPhase {
    Blocked,
    Applied,
    Committed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardedConfigReceipt {
    pub request_id: String,
    pub digest: String,
    pub service_boot_id: String,
    pub generation: u64,
    pub phase: GuardedConfigPhase,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardedConfigHoldReceipt {
    pub request_id: String,
    pub service_boot_id: String,
    pub cancelled: bool,
    pub blocked: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedGuardStatus {
    pub enrolled: bool,
    pub service_boot_id: String,
    pub generation: u64,
    pub phase: String,
    pub blocked_verified: bool,
    pub core_verified: bool,
    pub proxy_port: u16,
    pub expected_ip: Option<String>,
    pub observed_ip: Option<String>,
    pub checked_at: Option<u64>,
    pub program_paths: Vec<String>,
    pub lab_build: bool,
    pub message: String,
    #[serde(default)]
    pub notification: crate::model::FeishuStatus,
}
