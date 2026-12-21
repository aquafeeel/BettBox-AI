//! Serialized fail-closed configuration transactions. OS work is behind Driver.

use cg_protocol::{
    GuardedConfigHoldReceipt, GuardedConfigPhase, GuardedConfigReceipt, GuardedConfigRequest,
    ManagedGuardStatus,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordPhase {
    Pending,
    Blocked,
    Applied,
    Committing,
    Active,
    Fault,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedRecord {
    pub version: u32,
    pub generation: u64,
    pub request: GuardedConfigRequest,
    pub programs: Vec<String>,
    pub phase: RecordPhase,
    pub recover_automatically: bool,
}

/// One registry value binds recovery permission to the encrypted transaction.
/// A newer cancellation or setup intent invalidates an older journal on crash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineIntent {
    pub version: u32,
    pub request_id: String,
    pub generation: u64,
    pub held: bool,
    pub recover_automatically: bool,
}

impl MachineIntent {
    pub fn new(record: &ManagedRecord, held: bool) -> Self {
        Self {
            version: 1,
            request_id: record.request.id.clone(),
            generation: record.generation,
            held,
            recover_automatically: record.recover_automatically,
        }
    }
    pub fn allows_recovery(&self, record: &ManagedRecord) -> bool {
        self.version == 1
            && self.request_id == record.request.id
            && self.generation == record.generation
            && self.recover_automatically
            && record.recover_automatically
            && matches!(record.phase, RecordPhase::Active | RecordPhase::Fault)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct CoreProof {
    pub digest: String,
    pub generation: u64,
    pub fingerprint: String,
    pub committed: bool,
    pub lab_build: bool,
    pub listening: bool,
}

pub trait ManagedDriver: Send + 'static {
    /// Stages verified assets before exposing an unconfigured service endpoint.
    /// This operation must not start a core, reserve a port or release policy.
    fn prepare_unenrolled(&mut self) -> Result<(), String>;
    fn now_millis(&self) -> u64;
    fn validate_programs(&self, programs: &[String]) -> Result<(), String>;
    fn persist(&mut self, record: &ManagedRecord) -> Result<(), String>;
    fn set_machine_hold(&mut self, record: &ManagedRecord, held: bool) -> Result<(), String>;
    fn hold(&mut self, programs: &[String]) -> Result<(), String>;
    fn verify_policy(&mut self, programs: &[String], held: bool) -> Result<(), String>;
    fn stop_core(&mut self) -> Result<(), String>;
    fn start_core(&mut self, record: &ManagedRecord) -> Result<CoreProof, String>;
    fn read_core(&mut self) -> Result<CoreProof, String>;
    fn probe(&mut self) -> Result<String, String>;
    fn commit_core(&mut self) -> Result<CoreProof, String>;
    fn release(&mut self, programs: &[String]) -> Result<(), String>;
    /// Enables only the fixed package's loopback access after policy readback.
    fn prepare_isolation(&mut self, _program: &str) -> Result<(), String> {
        Err("Managed application isolation is unavailable".into())
    }
    fn lab_build(&self) -> bool;
}

pub fn request_digest(request: &GuardedConfigRequest) -> Result<String, String> {
    let bytes = serde_json::to_vec(&(
        1,
        &request.candidate_json,
        &request.expected_ip,
        &request.program_paths,
    ))
    .map_err(|_| "Invalid guarded request".to_string())?;
    Ok(Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

const OPERATION_BUDGET_MS: u64 = 12_000;

fn valid_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn validate_request(request: &GuardedConfigRequest) -> Result<(), String> {
    let bad = || "Invalid guarded configuration request".to_string();
    let ip: std::net::Ipv4Addr = request.expected_ip.parse().map_err(|_| bad())?;
    if !is_public_ipv4(ip) {
        return Err(bad());
    }
    if !valid_hex(&request.id)
        || !valid_hex(&request.digest)
        || request.candidate_json.len() > 200 * 1024
        || request.program_paths.is_empty()
        || request.program_paths.len() > 128
    {
        return Err(bad());
    }
    if !serde_json::from_str::<serde_json::Value>(&request.candidate_json)
        .map_err(|_| bad())?
        .is_object()
    {
        return Err(bad());
    }
    for path in &request.program_paths {
        let bytes = path.as_bytes();
        if bytes.len() < 8
            || bytes.len() > 32759
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1..3] != *b":\\"
            || !path.to_ascii_lowercase().ends_with(".exe")
            || path[2..].contains([':', '\0', '\r', '\n', '/'])
            || path[3..].split('\\').any(|part| {
                part.is_empty() || part == "." || part == ".." || part.ends_with(['.', ' '])
            })
        {
            return Err(bad());
        }
    }
    if request_digest(request)? != request.digest {
        return Err(bad());
    }
    Ok(())
}

fn is_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && a != 0
        && a < 224
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 192 && (b == 0 || b == 2 || b == 168 || (b == 88 && c == 99)))
        && !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        && !(a == 203 && b == 0 && c == 113)
}

pub struct ManagedConfigEngine<D: ManagedDriver> {
    driver: D,
    record: Option<ManagedRecord>,
    boot_id: String,
    fingerprint: Option<String>,
    core_committed: bool,
    blocked_verified: bool,
    core_verified: bool,
    observed_ip: Option<String>,
    checked_at: Option<u64>,
    last_check_ms: u64,
    recovery_successes: u8,
    last_error: String,
}

impl<D: ManagedDriver> ManagedConfigEngine<D> {
    pub fn new(driver: D, record: Option<ManagedRecord>, boot_id: String) -> Result<Self, String> {
        if boot_id.is_empty() {
            return Err("Service boot identity is unavailable".into());
        }
        let mut engine = Self {
            driver,
            record,
            boot_id,
            fingerprint: None,
            core_committed: false,
            blocked_verified: false,
            core_verified: false,
            observed_ip: None,
            checked_at: None,
            last_check_ms: 0,
            recovery_successes: 0,
            last_error: String::new(),
        };
        if let Some(record) = engine.record.as_ref() {
            validate_request(&record.request)?;
            if record.version != 1
                || record.generation == 0
                || record.programs.is_empty()
                || record.programs.len() > 128
                || !record
                    .request
                    .program_paths
                    .iter()
                    .all(|p| record.programs.iter().any(|s| s.eq_ignore_ascii_case(p)))
            {
                return Err("Stored managed configuration is invalid".into());
            }
            // A recovered process always starts behind a complete hold. Only a
            // previously committed, non-cancelled plan may recover automatically.
            let programs = record.programs.clone();
            engine.driver.stop_core()?;
            let record = engine.record.as_mut().expect("record");
            record.recover_automatically &=
                matches!(record.phase, RecordPhase::Active | RecordPhase::Fault);
            engine.driver.set_machine_hold(record, true)?;
            engine.driver.hold(&programs)?;
            engine.driver.verify_policy(&programs, true)?;
            engine.blocked_verified = true;
            let record = engine.record.as_mut().expect("record");
            record.phase = RecordPhase::Fault;
            engine.driver.persist(record)?;
        } else {
            // Large executable staging belongs to service initialization. The
            // first guarded request retains the same bounded hold deadline.
            engine.driver.prepare_unenrolled()?;
        }
        Ok(engine)
    }

    pub fn enrolled(&self) -> bool {
        self.record.is_some()
    }

    pub fn status(&self) -> ManagedGuardStatus {
        let record = self.record.as_ref();
        ManagedGuardStatus {
            enrolled: record.is_some(),
            service_boot_id: self.boot_id.clone(),
            generation: record.map_or(0, |r| r.generation),
            phase: record
                .map_or("unconfigured", |r| match r.phase {
                    RecordPhase::Pending => "pending",
                    RecordPhase::Blocked => "blocked",
                    RecordPhase::Applied => "applied",
                    RecordPhase::Committing => "committing",
                    RecordPhase::Active => "active",
                    RecordPhase::Fault => {
                        if r.recover_automatically {
                            "recovering"
                        } else {
                            "held"
                        }
                    }
                    RecordPhase::Cancelled => "held",
                })
                .into(),
            blocked_verified: self.blocked_verified,
            core_verified: self.core_verified,
            proxy_port: 17890,
            expected_ip: record.map(|r| r.request.expected_ip.clone()),
            observed_ip: self.observed_ip.clone(),
            checked_at: self.checked_at,
            program_paths: record.map_or_else(Vec::new, |r| r.programs.clone()),
            lab_build: self.driver.lab_build(),
            message: self.last_error.clone(),
            notification: Default::default(),
        }
    }

    fn deadline(&self, start: u64) -> Result<(), String> {
        if self.driver.now_millis().saturating_sub(start) >= OPERATION_BUDGET_MS {
            Err("Managed operation exceeded its service deadline".into())
        } else {
            Ok(())
        }
    }

    fn receipt(&self, phase: GuardedConfigPhase) -> GuardedConfigReceipt {
        let record = self.record.as_ref().expect("guarded transaction");
        GuardedConfigReceipt {
            request_id: record.request.id.clone(),
            digest: record.request.digest.clone(),
            service_boot_id: self.boot_id.clone(),
            generation: record.generation,
            phase,
        }
    }

    fn check_receipt(
        &self,
        receipt: &GuardedConfigReceipt,
        phase: GuardedConfigPhase,
    ) -> Result<(), String> {
        if self.record.is_none() || *receipt != self.receipt(phase) {
            Err("Stale or mismatched managed receipt".into())
        } else {
            Ok(())
        }
    }

    fn check_proof(&self, proof: &CoreProof, committed: bool) -> Result<(), String> {
        let r = self.record.as_ref().ok_or("No managed transaction")?;
        if proof.digest != r.request.digest
            || proof.generation != r.generation
            || !valid_hex(&proof.fingerprint)
            || !proof.listening
            || proof.committed != committed
            || proof.lab_build != self.driver.lab_build()
            || self
                .fingerprint
                .as_ref()
                .is_some_and(|f| f != &proof.fingerprint)
        {
            return Err("Managed core readback did not match".into());
        }
        Ok(())
    }

    fn persist(&mut self) -> Result<(), String> {
        self.driver
            .persist(self.record.as_ref().ok_or("No managed transaction")?)
    }

    fn fail_closed(&mut self, can_recover: bool) -> bool {
        self.core_verified = false;
        self.recovery_successes = 0;
        self.fingerprint = None;
        self.core_committed = false;
        self.last_error="Protected applications are held while the residential route is unavailable or unverified".into();
        let Some(record) = self.record.as_mut() else {
            self.blocked_verified = false;
            let _ = self.driver.stop_core();
            return false;
        };
        record.phase = RecordPhase::Fault;
        record.recover_automatically = can_recover;
        let programs = record.programs.clone();
        // First prevent new application traffic, then discard the old core's
        // pending requests. A client timeout does not cancel its upstream dial.
        // Each cleanup is attempted even when another operation fails.
        let held = self.driver.hold(&programs).is_ok()
            && self.driver.verify_policy(&programs, true).is_ok();
        let stopped = self.driver.stop_core().is_ok();
        let marker = self.driver.set_machine_hold(record, true).is_ok();
        let persisted = self.driver.persist(record).is_ok();
        self.blocked_verified = held && stopped;
        stopped && marker && persisted && held
    }

    pub fn begin(&mut self, request: GuardedConfigRequest) -> Result<GuardedConfigReceipt, String> {
        validate_request(&request)?;
        self.driver
            .validate_programs(&request.program_paths)
            .map_err(|_| "Protected executable validation failed")?;
        if let Some(r) = self.record.as_ref() {
            if r.request.id == request.id
                || matches!(
                    r.phase,
                    RecordPhase::Pending
                        | RecordPhase::Blocked
                        | RecordPhase::Applied
                        | RecordPhase::Committing
                )
            {
                return Err(
                    "A managed transaction is already pending or this request was already used"
                        .into(),
                );
            }
        }
        let start = self.driver.now_millis();
        let mut programs = self
            .record
            .as_ref()
            .map_or_else(Vec::new, |r| r.programs.clone());
        for path in &request.program_paths {
            if !programs.iter().any(|s| s.eq_ignore_ascii_case(path)) {
                programs.push(path.clone());
            }
        }
        if programs.len() > 128 {
            return Err("Managed executable scope exceeds the limit".into());
        }
        let generation = self
            .record
            .as_ref()
            .map_or(1, |r| r.generation.saturating_add(1));
        self.record = Some(ManagedRecord {
            version: 1,
            generation,
            request,
            programs: programs.clone(),
            phase: RecordPhase::Pending,
            recover_automatically: false,
        });
        self.blocked_verified = false;
        self.core_verified = false;
        self.observed_ip = None;
        self.fingerprint = None;
        self.core_committed = false;
        self.last_error.clear();
        let result = (|| {
            self.driver
                .set_machine_hold(self.record.as_ref().expect("record"), true)?;
            self.persist()?;
            self.deadline(start)?;
            self.driver.hold(&programs)?;
            self.driver.stop_core()?;
            self.driver.verify_policy(&programs, true)?;
            self.deadline(start)?;
            self.blocked_verified = true;
            self.record.as_mut().expect("record").phase = RecordPhase::Blocked;
            self.persist()?;
            self.deadline(start)?;
            Ok(self.receipt(GuardedConfigPhase::Blocked))
        })();
        result.map_err(|_: String| {
            self.fail_closed(false);
            "Could not confirm a complete application hold".into()
        })
    }

    pub fn apply(
        &mut self,
        receipt: &GuardedConfigReceipt,
    ) -> Result<GuardedConfigReceipt, String> {
        self.check_receipt(receipt, GuardedConfigPhase::Blocked)?;
        if self
            .record
            .as_ref()
            .is_none_or(|r| r.phase != RecordPhase::Blocked)
        {
            return Err("Managed apply is out of order".into());
        }
        let start = self.driver.now_millis();
        let result = (|| {
            let record = self.record.as_ref().expect("record").clone();
            self.driver.verify_policy(&record.programs, true)?;
            let proof = self.driver.start_core(&record)?;
            self.check_proof(&proof, false)?;
            self.fingerprint = Some(proof.fingerprint);
            self.deadline(start)?;
            let readback = self.driver.read_core()?;
            self.check_proof(&readback, false)?;
            self.driver.verify_policy(&record.programs, true)?;
            self.record.as_mut().expect("record").phase = RecordPhase::Applied;
            self.persist()?;
            self.deadline(start)?;
            Ok(self.receipt(GuardedConfigPhase::Applied))
        })();
        result.map_err(|_: String| {
            self.fail_closed(false);
            "Managed configuration was not applied and verified".into()
        })
    }

    pub fn verify_and_commit(
        &mut self,
        receipt: &GuardedConfigReceipt,
    ) -> Result<GuardedConfigReceipt, String> {
        self.check_receipt(receipt, GuardedConfigPhase::Applied)?;
        if self
            .record
            .as_ref()
            .is_none_or(|r| r.phase != RecordPhase::Applied)
        {
            return Err("Managed commit is out of order".into());
        }
        let start = self.driver.now_millis();
        let result = self.commit_verified(start, false);
        result.map_err(|_: String| {
            self.fail_closed(false);
            "Residential exit or protection verification failed. Applications remain held"
                .to_string()
        })?;
        Ok(self.receipt(GuardedConfigPhase::Committed))
    }

    fn commit_verified(&mut self, start: u64, probe_already_passed: bool) -> Result<(), String> {
        let record = self
            .record
            .as_ref()
            .ok_or("No managed transaction")?
            .clone();
        self.driver.verify_policy(&record.programs, true)?;
        let readback = self.driver.read_core()?;
        self.check_proof(&readback, self.core_committed)?;
        if !probe_already_passed {
            let observed = self.driver.probe()?;
            self.observed_ip = Some(observed.clone());
            self.checked_at = Some(crate::protocol::now_unix_secs());
            if observed != record.request.expected_ip {
                return Err("Residential exit differs from the pinned IPv4".into());
            }
        }
        self.deadline(start)?;
        let readback = self.driver.read_core()?;
        self.check_proof(&readback, self.core_committed)?;
        self.record.as_mut().expect("record").phase = RecordPhase::Committing;
        self.persist()?;
        let proof = self.driver.commit_core()?;
        self.check_proof(&proof, true)?;
        self.core_committed = true;
        self.driver.verify_policy(&record.programs, true)?;
        self.deadline(start)?;
        self.driver.release(&record.programs)?;
        self.driver.verify_policy(&record.programs, false)?;
        self.deadline(start)?;
        self.record.as_mut().expect("record").phase = RecordPhase::Active;
        self.record.as_mut().expect("record").recover_automatically = true;
        self.persist()?;
        self.driver
            .set_machine_hold(self.record.as_ref().expect("record"), false)?;
        self.deadline(start)?;
        self.blocked_verified = false;
        self.core_verified = true;
        self.last_error.clear();
        self.last_check_ms = self.driver.now_millis();
        self.recovery_successes = 0;
        Ok(())
    }

    /// Revalidates service-owned policy without executing a caller command.
    /// Existing applications keep their current policy throughout this check.
    pub fn prepare_launch(&mut self, program: &str) -> Result<ManagedGuardStatus, String> {
        let record = self.record.as_ref().ok_or("No managed transaction")?;
        if record.phase != RecordPhase::Active
            || !self.core_verified
            || !record
                .programs
                .iter()
                .any(|path| path.eq_ignore_ascii_case(program))
        {
            return Err("Launch requires an active route and an enrolled executable".into());
        }
        let programs = record.programs.clone();
        let expected = record.request.expected_ip.clone();
        let start = self.driver.now_millis();
        let result = (|| {
            let proof = self.driver.read_core()?;
            self.check_proof(&proof, true)?;
            self.driver.verify_policy(&programs, false)?;
            self.deadline(start)?;
            self.driver.prepare_isolation(program)?;
            self.deadline(start)?;
            let proof = self.driver.read_core()?;
            self.check_proof(&proof, true)?;
            self.driver.verify_policy(&programs, false)?;
            let observed = self.driver.probe()?;
            self.observed_ip = Some(observed.clone());
            self.checked_at = Some(crate::protocol::now_unix_secs());
            if observed != expected {
                return Err("Residential exit changed during launch preparation".into());
            }
            self.deadline(start)?;
            Ok(self.status())
        })();
        result.map_err(|_: String| {
            self.fail_closed(true);
            "Protected launch could not be verified. Applications remain held".into()
        })
    }

    pub fn cancel(&mut self, request_id: &str) -> Result<GuardedConfigHoldReceipt, String> {
        if !valid_hex(request_id)
            || self
                .record
                .as_ref()
                .is_none_or(|r| r.request.id != request_id)
        {
            return Err("Cancellation does not match the current transaction".into());
        }
        let blocked = self.fail_closed(false);
        if blocked {
            self.record.as_mut().expect("record").phase = RecordPhase::Cancelled;
            self.persist()
                .map_err(|_| "Cancellation was not persisted")?;
        }
        Ok(GuardedConfigHoldReceipt {
            request_id: request_id.into(),
            service_boot_id: self.boot_id.clone(),
            cancelled: blocked,
            blocked,
        })
    }

    pub fn shutdown_hold(&mut self) -> bool {
        if self.enrolled() {
            let recover = self
                .record
                .as_ref()
                .is_some_and(|r| r.recover_automatically);
            self.fail_closed(recover)
        } else {
            true
        }
    }

    pub fn tick(&mut self) {
        let Some(record) = self.record.as_ref() else {
            return;
        };
        let now = self.driver.now_millis();
        let interval = if record.phase == RecordPhase::Active {
            10_000
        } else {
            5_000
        };
        if now.saturating_sub(self.last_check_ms) < interval {
            return;
        }
        self.last_check_ms = now;
        if record.phase == RecordPhase::Active {
            let result = (|| {
                let record = self.record.as_ref().expect("record").clone();
                let proof = self.driver.read_core()?;
                self.check_proof(&proof, true)?;
                self.driver.verify_policy(&record.programs, false)?;
                let ip = self.driver.probe()?;
                self.observed_ip = Some(ip.clone());
                self.checked_at = Some(crate::protocol::now_unix_secs());
                if ip != record.request.expected_ip {
                    return Err("Pinned exit changed".into());
                }
                self.deadline(now)?;
                Ok::<_, String>(())
            })();
            if result.is_err() {
                self.fail_closed(true);
            }
            return;
        }
        if record.phase != RecordPhase::Fault || !record.recover_automatically {
            return;
        }
        let result = (|| {
            let record = self.record.as_ref().expect("record").clone();
            self.driver.verify_policy(&record.programs, true)?;
            if self.fingerprint.is_none() {
                let proof = self.driver.start_core(&record)?;
                self.check_proof(&proof, false)?;
                self.fingerprint = Some(proof.fingerprint);
                self.core_committed = false;
            }
            let proof = self.driver.read_core()?;
            self.check_proof(&proof, self.core_committed)?;
            let ip = self.driver.probe()?;
            self.observed_ip = Some(ip.clone());
            self.checked_at = Some(crate::protocol::now_unix_secs());
            if ip != record.request.expected_ip {
                return Err("Pinned exit changed".into());
            }
            self.deadline(now)?;
            self.recovery_successes = self.recovery_successes.saturating_add(1);
            if self.recovery_successes >= 3 {
                self.commit_verified(now, true)?;
            }
            Ok::<_, String>(())
        })();
        if result.is_err() {
            self.fail_closed(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_binds_program_paths_and_expected_exit() {
        let a = request_fixture();
        let mut b = a.clone();
        b.program_paths[0] = r"C:\Lab\Other.exe".into();
        assert_ne!(request_digest(&a).unwrap(), request_digest(&b).unwrap());
        b = a.clone();
        b.expected_ip = "8.8.4.4".into();
        assert_ne!(request_digest(&a).unwrap(), request_digest(&b).unwrap());
    }

    #[test]
    fn expected_exit_rejects_reserved_or_noncanonical_ipv4_addresses() {
        for ip in [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.2",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "008.008.008.008",
        ] {
            let mut request = request_fixture();
            request.expected_ip = ip.into();
            request.digest = request_digest(&request).unwrap();
            assert!(validate_request(&request).is_err(), "accepted {ip}");
        }
        let request = request_fixture();
        assert!(validate_request(&request).is_ok());
    }

    fn request_fixture() -> cg_protocol::GuardedConfigRequest {
        let mut request = cg_protocol::GuardedConfigRequest {
            id: "1".repeat(64),
            candidate_json: "{}".into(),
            expected_ip: "8.8.8.8".into(),
            program_paths: vec![r"C:\Lab\Protected.exe".into()],
            digest: String::new(),
        };
        request.digest = request_digest(&request).unwrap();
        request
    }

    #[derive(Default)]
    struct FakeDriver {
        events: Vec<String>,
        record: Option<ManagedRecord>,
        held: bool,
        core: Option<CoreProof>,
        fail_at: Option<&'static str>,
        observed: Option<String>,
        now: u64,
        delayed: Option<&'static str>,
    }
    impl FakeDriver {
        fn step(&mut self, name: &'static str) -> Result<(), String> {
            self.events.push(name.into());
            if self.delayed == Some(name) {
                self.now += 12000;
            }
            if self.fail_at == Some(name) {
                Err("simulated OS failure with SECRET".into())
            } else {
                Ok(())
            }
        }
    }
    impl ManagedDriver for FakeDriver {
        fn prepare_unenrolled(&mut self) -> Result<(), String> {
            self.step("prepare_unenrolled")
        }
        fn now_millis(&self) -> u64 {
            self.now
        }
        fn validate_programs(&self, _: &[String]) -> Result<(), String> {
            Ok(())
        }
        fn persist(&mut self, r: &ManagedRecord) -> Result<(), String> {
            self.step("persist")?;
            self.record = Some(r.clone());
            Ok(())
        }
        fn set_machine_hold(&mut self, _: &ManagedRecord, held: bool) -> Result<(), String> {
            self.step(if held {
                "machine_hold"
            } else {
                "machine_active"
            })
        }
        fn hold(&mut self, _: &[String]) -> Result<(), String> {
            self.step("hold")?;
            self.held = true;
            Ok(())
        }
        fn verify_policy(&mut self, _: &[String], held: bool) -> Result<(), String> {
            self.step(if held { "verify_held" } else { "verify_active" })?;
            if self.held == held {
                Ok(())
            } else {
                Err("policy mismatch".into())
            }
        }
        fn stop_core(&mut self) -> Result<(), String> {
            self.step("stop")?;
            self.core = None;
            Ok(())
        }
        fn start_core(&mut self, r: &ManagedRecord) -> Result<CoreProof, String> {
            self.step("start")?;
            let p = CoreProof {
                digest: r.request.digest.clone(),
                generation: r.generation,
                fingerprint: "a".repeat(64),
                committed: false,
                lab_build: false,
                listening: true,
            };
            self.core = Some(p.clone());
            Ok(p)
        }
        fn read_core(&mut self) -> Result<CoreProof, String> {
            self.step("read")?;
            self.core.clone().ok_or("no core".into())
        }
        fn probe(&mut self) -> Result<String, String> {
            self.step("probe")?;
            Ok(self.observed.clone().unwrap_or("8.8.8.8".into()))
        }
        fn commit_core(&mut self) -> Result<CoreProof, String> {
            self.step("commit")?;
            let p = self.core.as_mut().ok_or("no core")?;
            p.committed = true;
            Ok(p.clone())
        }
        fn release(&mut self, _: &[String]) -> Result<(), String> {
            self.step("release")?;
            self.held = false;
            Ok(())
        }
        fn prepare_isolation(&mut self, _: &str) -> Result<(), String> {
            self.step("prepare_isolation")
        }
        fn lab_build(&self) -> bool {
            false
        }
    }

    #[test]
    fn managed_launch_rechecks_the_active_route_before_preparing_loopback() {
        let (mut engine, receipt) = applied_engine();
        assert!(engine.prepare_launch(r"C:\Lab\Protected.exe").is_err());
        engine.verify_and_commit(&receipt).unwrap();
        engine.driver.events.clear();
        assert!(engine.prepare_launch(r"C:\Lab\Unknown.exe").is_err());
        assert!(engine.driver.events.is_empty());
        let state = engine.prepare_launch(r"c:\lab\PROTECTED.exe").unwrap();
        assert_eq!(state.phase, "active");
        assert!(state.core_verified && !state.blocked_verified);
        assert_eq!(
            engine.driver.events,
            [
                "read",
                "verify_active",
                "prepare_isolation",
                "read",
                "verify_active",
                "probe"
            ]
        );
    }

    #[test]
    fn managed_launch_failure_or_deadline_holds_and_stops_the_old_core() {
        for failure in [
            "read",
            "verify_active",
            "prepare_isolation",
            "probe",
            "wrong_exit",
            "deadline",
        ] {
            let (mut engine, receipt) = applied_engine();
            engine.verify_and_commit(&receipt).unwrap();
            engine.driver.events.clear();
            match failure {
                "wrong_exit" => engine.driver.observed = Some("8.8.4.4".into()),
                "deadline" => engine.driver.delayed = Some("prepare_isolation"),
                _ => engine.driver.fail_at = Some(failure),
            }
            let error = engine.prepare_launch(r"C:\Lab\Protected.exe").unwrap_err();
            assert!(!error.contains("SECRET"));
            assert!(engine.driver.held, "{failure}");
            assert!(engine.driver.core.is_none(), "{failure}");
            assert!(!engine.status().core_verified, "{failure}");
            assert!(!engine.driver.events.iter().any(|event| event == "release"));
        }
    }

    #[test]
    fn unenrolled_startup_prepares_assets_before_the_first_transaction() {
        let driver = FakeDriver {
            delayed: Some("prepare_unenrolled"),
            ..FakeDriver::default()
        };
        let mut engine = ManagedConfigEngine::new(driver, None, "boot-a".into()).unwrap();
        assert_eq!(engine.driver.events, ["prepare_unenrolled"]);
        assert!(engine.driver.record.is_none() && engine.driver.core.is_none());
        assert!(!engine.status().enrolled && !engine.status().core_verified);
        assert!(engine.begin(request_fixture()).is_ok());
        assert_eq!(
            engine
                .driver
                .events
                .iter()
                .filter(|e| *e == "prepare_unenrolled")
                .count(),
            1
        );
    }

    #[test]
    fn unenrolled_preparation_failure_prevents_a_ready_service() {
        let driver = FakeDriver {
            fail_at: Some("prepare_unenrolled"),
            ..FakeDriver::default()
        };
        assert!(ManagedConfigEngine::new(driver, None, "boot-a".into()).is_err());
    }

    #[test]
    fn recovered_startup_holds_before_staging_and_never_uses_unenrolled_preparation() {
        let (engine, _) = applied_engine();
        let record = engine.record.clone();
        let recovered =
            ManagedConfigEngine::new(FakeDriver::default(), record, "boot-b".into()).unwrap();
        assert!(recovered.status().blocked_verified);
        assert!(!recovered
            .driver
            .events
            .iter()
            .any(|e| e == "prepare_unenrolled"));
        let index = |name| {
            recovered
                .driver
                .events
                .iter()
                .position(|e| e == name)
                .unwrap()
        };
        assert!(index("machine_hold") < index("hold"));
        assert!(index("hold") < index("verify_held"));
    }

    #[test]
    fn real_transaction_orders_block_apply_readback_probe_and_release() {
        let mut engine =
            ManagedConfigEngine::new(FakeDriver::default(), None, "boot-a".into()).unwrap();
        let blocked = engine.begin(request_fixture()).unwrap();
        assert!(engine.driver.held);
        assert!(engine.driver.core.is_none());
        let applied = engine.apply(&blocked).unwrap();
        assert!(engine.driver.held);
        assert!(!engine.driver.events.iter().any(|s| s == "release"));
        let committed = engine.verify_and_commit(&applied).unwrap();
        assert_eq!(committed.phase, cg_protocol::GuardedConfigPhase::Committed);
        assert!(!engine.driver.held);
        let events = &engine.driver.events;
        let index = |name| events.iter().position(|s| s == name).unwrap();
        assert!(index("machine_hold") < index("persist"));
        assert!(index("hold") < index("start"));
        assert!(index("start") < index("probe"));
        assert!(index("probe") < index("commit"));
        assert!(index("commit") < index("release"));
        assert!(index("release") < index("machine_active"));
    }

    fn applied_engine() -> (ManagedConfigEngine<FakeDriver>, GuardedConfigReceipt) {
        let mut engine =
            ManagedConfigEngine::new(FakeDriver::default(), None, "boot-a".into()).unwrap();
        let blocked = engine.begin(request_fixture()).unwrap();
        let applied = engine.apply(&blocked).unwrap();
        (engine, applied)
    }

    #[test]
    fn every_commit_failure_keeps_the_application_held_and_redacts_driver_errors() {
        for failure in [
            "read",
            "probe",
            "persist",
            "commit",
            "release",
            "verify_active",
            "machine_active",
        ] {
            let (mut engine, receipt) = applied_engine();
            engine.driver.fail_at = Some(failure);
            let error = engine.verify_and_commit(&receipt).unwrap_err();
            assert!(!error.contains("SECRET"), "{failure}");
            assert!(engine.driver.held, "{failure}");
            assert!(engine.driver.core.is_none(), "{failure}");
            assert!(!engine.status().core_verified, "{failure}");
            assert!(
                !engine.record.as_ref().unwrap().recover_automatically,
                "{failure}"
            );
        }
    }

    #[test]
    fn wrong_exit_or_a_late_probe_never_releases_the_hold() {
        for late in [false, true] {
            let (mut engine, receipt) = applied_engine();
            if late {
                engine.driver.delayed = Some("probe");
            } else {
                engine.driver.observed = Some("8.8.4.4".into());
            }
            assert!(engine.verify_and_commit(&receipt).is_err());
            assert!(!engine.driver.events.iter().any(|s| s == "release"));
            assert!(engine.driver.held);
            assert!(engine.driver.core.is_none());
        }
    }

    #[test]
    fn cancellation_is_idempotent_and_rejects_late_apply_or_commit() {
        let (mut engine, receipt) = applied_engine();
        for _ in 0..2 {
            let hold = engine.cancel(&receipt.request_id).unwrap();
            assert!(hold.blocked && hold.cancelled);
        }
        assert!(engine.verify_and_commit(&receipt).is_err());
        let mut stale = receipt.clone();
        stale.phase = GuardedConfigPhase::Blocked;
        assert!(engine.apply(&stale).is_err());
        engine.driver.now = 120_000;
        engine.tick();
        assert!(engine.driver.held && engine.driver.core.is_none());
    }

    #[test]
    fn receipts_are_bound_to_the_service_boot_and_current_generation() {
        let (mut engine, receipt) = applied_engine();
        for stale in [
            GuardedConfigReceipt {
                service_boot_id: "old-boot".into(),
                ..receipt.clone()
            },
            GuardedConfigReceipt {
                generation: receipt.generation + 1,
                ..receipt.clone()
            },
        ] {
            assert!(engine.verify_and_commit(&stale).is_err());
            assert!(engine.driver.held);
        }
    }

    #[test]
    fn interrupted_setup_never_recovers_automatically_after_service_restart() {
        let (engine, _) = applied_engine();
        let record = engine.record.clone();
        let mut restarted =
            ManagedConfigEngine::new(FakeDriver::default(), record, "boot-b".into()).unwrap();
        for now in [5000, 10000, 15000, 30000] {
            restarted.driver.now = now;
            restarted.tick();
        }
        assert!(restarted.driver.held && restarted.driver.core.is_none());
        assert_eq!(restarted.status().phase, "held");
    }

    #[test]
    fn a_committed_route_requires_three_matching_checks_to_recover_after_restart() {
        let (mut engine, receipt) = applied_engine();
        engine.verify_and_commit(&receipt).unwrap();
        let mut restarted = ManagedConfigEngine::new(
            FakeDriver::default(),
            engine.record.clone(),
            "boot-b".into(),
        )
        .unwrap();
        for now in [5000, 10000] {
            restarted.driver.now = now;
            restarted.tick();
            assert!(restarted.driver.held);
        }
        restarted.driver.now = 15000;
        restarted.tick();
        assert_eq!(restarted.status().phase, "active");
        assert!(!restarted.driver.held);
    }

    #[test]
    fn a_failed_live_check_stops_the_core_then_recovers_only_the_original_exit() {
        let (mut engine, receipt) = applied_engine();
        engine.verify_and_commit(&receipt).unwrap();
        engine.driver.observed = Some("8.8.4.4".into());
        engine.driver.now = 10000;
        engine.tick();
        assert!(engine.driver.held && engine.driver.core.is_none());
        for now in [15000, 20000, 25000] {
            engine.driver.now = now;
            engine.tick();
            assert!(engine.driver.held);
        }
        engine.driver.observed = None;
        for now in [30000, 35000] {
            engine.driver.now = now;
            engine.tick();
            assert!(engine.driver.held);
        }
        engine.driver.now = 40000;
        engine.tick();
        assert_eq!(engine.status().phase, "active");
    }

    #[test]
    fn residential_outage_verifies_the_hold_then_discards_the_old_core_before_recovery() {
        let (mut engine, receipt) = applied_engine();
        engine.verify_and_commit(&receipt).unwrap();
        engine.driver.events.clear();
        engine.driver.fail_at = Some("probe");
        engine.driver.now = 10000;
        engine.tick();
        assert!(engine.driver.held);
        assert!(
            engine.driver.core.is_none(),
            "A timed-out request must not remain queued in the old managed core"
        );
        let events = &engine.driver.events;
        let index = |name| events.iter().position(|s| s == name).unwrap();
        assert!(index("hold") < index("verify_held"));
        assert!(index("verify_held") < index("stop"));
        assert!(index("stop") < index("persist"));
        assert!(engine.fingerprint.is_none() && !engine.core_committed);
        engine.driver.fail_at = None;
        for now in [15000, 20000] {
            engine.driver.now = now;
            engine.tick();
            assert!(engine.driver.held);
        }
        engine.driver.now = 25000;
        engine.tick();
        assert_eq!(engine.status().phase, "active");
        assert!(engine.driver.events.iter().any(|s| s == "start"));
    }

    #[test]
    fn fault_cleanup_attempts_both_isolation_and_core_stop_despite_each_driver_failure() {
        for failure in ["hold", "verify_held", "stop", "machine_hold", "persist"] {
            let (mut engine, receipt) = applied_engine();
            engine.verify_and_commit(&receipt).unwrap();
            engine.driver.events.clear();
            engine.driver.fail_at = Some(failure);
            assert!(!engine.fail_closed(true), "{failure}");
            for attempted in ["hold", "stop", "machine_hold", "persist"] {
                assert!(
                    engine.driver.events.iter().any(|e| e == attempted),
                    "{failure} {attempted}"
                );
            }
            if failure == "stop" {
                assert!(
                    !engine.status().blocked_verified,
                    "Unstopped old requests are unverified"
                );
            } else {
                assert!(engine.driver.core.is_none(), "{failure}");
            }
        }
    }

    #[test]
    fn integrity_failure_stops_the_core_and_never_preserves_an_unverified_runtime() {
        let (mut engine, receipt) = applied_engine();
        engine.verify_and_commit(&receipt).unwrap();
        engine.driver.core.as_mut().unwrap().fingerprint = "b".repeat(64);
        engine.driver.now = 10000;
        engine.tick();
        assert!(engine.driver.held && engine.driver.core.is_none());
    }

    #[test]
    fn machine_recovery_intent_must_match_the_exact_durable_transaction() {
        let (mut engine, receipt) = applied_engine();
        engine.verify_and_commit(&receipt).unwrap();
        let record = engine.record.as_ref().unwrap();
        let mut intent = MachineIntent::new(record, false);
        assert!(intent.allows_recovery(record));
        intent.recover_automatically = false;
        assert!(!intent.allows_recovery(record));
        intent = MachineIntent::new(record, true);
        assert!(intent.allows_recovery(record));
        intent.generation += 1;
        assert!(!intent.allows_recovery(record));
        intent = MachineIntent::new(record, true);
        intent.request_id = "2".repeat(64);
        assert!(!intent.allows_recovery(record));
    }
}
