//! Offline-guest feasibility helper. Never installed by the product package.
//!
//! The default dynamic filters disappear when this helper exits. Explicit
//! persistent commands leave only this run's package policy until owned cleanup.
//! Neither mode is a production protection service or application launcher.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Dynamic,
    Held,
    Active,
    ReadHeld,
    ReadActive,
    PauseActive,
    Cleanup,
}

fn action(argument: Option<&str>) -> Option<Action> {
    Some(match argument {
        None => Action::Dynamic,
        Some("persistent-held") => Action::Held,
        Some("persistent-active") => Action::Active,
        Some("persistent-read-held") => Action::ReadHeld,
        Some("persistent-read-active") => Action::ReadActive,
        Some("persistent-pause-active") => Action::PauseActive,
        Some("persistent-cleanup") => Action::Cleanup,
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    NonLoopbackV4,
    OtherPortV4,
    NonTcpV4,
    AllV6,
    HoldV4,
}

fn valid_run_id(run: &str) -> bool {
    let bytes = run.as_bytes();
    bytes.len() == 16
        && bytes[8] == b'T'
        && bytes[15] == b'Z'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 8 || i == 15 || b.is_ascii_digit())
}

fn kinds(held: bool) -> Vec<Kind> {
    let mut result = vec![
        Kind::NonLoopbackV4,
        Kind::OtherPortV4,
        Kind::NonTcpV4,
        Kind::AllV6,
    ];
    if held {
        result.push(Kind::HoldV4);
    }
    result
}

fn main() {
    #[cfg(windows)]
    if let Err(error) = native::run() {
        eprintln!("{error}");
        std::process::exit(20);
    }
    #[cfg(not(windows))]
    {
        eprintln!("This experiment requires the disposable Windows guest");
        std::process::exit(20);
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{
        ffi::c_void,
        fs,
        path::Path,
        ptr,
        time::{Duration, Instant},
    };
    use windows::{
        core::{GUID, PCWSTR, PWSTR},
        Win32::{
            Foundation::{
                FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, HANDLE,
            },
            NetworkManagement::WindowsFilteringPlatform::*,
            Security::{EqualSid, FreeSid, PSECURITY_DESCRIPTOR, PSID, SID},
            System::Rpc::RPC_C_AUTHN_WINNT,
        },
    };

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    #[link(name = "userenv")]
    extern "system" {
        fn DeriveAppContainerSidFromAppContainerName(name: PCWSTR, sid: *mut PSID) -> i32;
    }

    fn check(code: u32, operation: &str) -> Result<()> {
        if code == 0 {
            Ok(())
        } else {
            Err(format!("{operation} failed with Windows error {code}").into())
        }
    }

    fn key(run: &str, role: u8) -> GUID {
        let mut hash = Sha256::new();
        hash.update(b"BettBoxAI offline AppContainer policy experiment v1\0");
        hash.update(run.as_bytes());
        hash.update([role]);
        let digest = hash.finalize();
        GUID::from_u128(u128::from_be_bytes(digest[..16].try_into().unwrap()))
    }

    fn sublayer_weight(run: &str) -> u16 {
        // Separate this run from the product's existing 0x7fff sublayer while
        // retaining exact readback. A collision is a safe experiment failure.
        0x4000 | ((key(run, 103).to_u128() as u16) & 0x1fff)
    }

    struct Sid(PSID);
    impl Drop for Sid {
        fn drop(&mut self) {
            unsafe {
                FreeSid(self.0);
            }
        }
    }

    struct Engine(HANDLE);
    impl Drop for Engine {
        fn drop(&mut self) {
            unsafe {
                let _ = FwpmEngineClose0(self.0);
            }
        }
    }

    struct Allocation<T>(*mut T);
    impl<T> Drop for Allocation<T> {
        fn drop(&mut self) {
            unsafe {
                FwpmFreeMemory0(&mut self.0 as *mut *mut T as *mut *mut c_void);
            }
        }
    }

    struct Transaction<'a> {
        engine: &'a Engine,
        committed: bool,
    }
    impl<'a> Transaction<'a> {
        fn begin(engine: &'a Engine) -> Result<Self> {
            unsafe {
                check(FwpmTransactionBegin0(engine.0, 0), "Begin lab transaction")?;
            }
            Ok(Self {
                engine,
                committed: false,
            })
        }
        fn commit(mut self) -> Result<()> {
            unsafe {
                check(
                    FwpmTransactionCommit0(self.engine.0),
                    "Commit lab transaction",
                )?;
            }
            self.committed = true;
            Ok(())
        }
    }
    impl Drop for Transaction<'_> {
        fn drop(&mut self) {
            if !self.committed {
                unsafe {
                    let _ = FwpmTransactionAbort0(self.engine.0);
                }
            }
        }
    }

    fn layer(kind: Kind) -> GUID {
        if kind == Kind::AllV6 {
            FWPM_LAYER_ALE_AUTH_CONNECT_V6
        } else {
            FWPM_LAYER_ALE_AUTH_CONNECT_V4
        }
    }

    fn conditions(kind: Kind, sid: PSID) -> Vec<FWPM_FILTER_CONDITION0> {
        let mut result = vec![FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_PACKAGE_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_SID,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    sid: sid.0.cast::<SID>(),
                },
            },
        }];
        let extra = match kind {
            Kind::NonLoopbackV4 => Some((
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: 0x7f000001 },
            )),
            Kind::OtherPortV4 => Some((
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: 17890 },
            )),
            Kind::NonTcpV4 => Some((
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: 6 },
            )),
            Kind::AllV6 | Kind::HoldV4 => None,
        };
        if let Some((field, data_type, value)) = extra {
            result.push(FWPM_FILTER_CONDITION0 {
                fieldKey: field,
                matchType: FWP_MATCH_NOT_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: data_type,
                    Anonymous: value,
                },
            });
        }
        result
    }

    fn same_condition(actual: &FWPM_FILTER_CONDITION0, expected: &FWPM_FILTER_CONDITION0) -> bool {
        if actual.fieldKey != expected.fieldKey
            || actual.matchType != expected.matchType
            || actual.conditionValue.r#type != expected.conditionValue.r#type
        {
            return false;
        }
        unsafe {
            let a = actual.conditionValue.Anonymous;
            let b = expected.conditionValue.Anonymous;
            match expected.conditionValue.r#type {
                FWP_SID => {
                    !a.sid.is_null()
                        && !b.sid.is_null()
                        && EqualSid(PSID(a.sid.cast()), PSID(b.sid.cast())).is_ok()
                }
                FWP_UINT8 => a.uint8 == b.uint8,
                FWP_UINT16 => a.uint16 == b.uint16,
                FWP_UINT32 => a.uint32 == b.uint32,
                _ => false,
            }
        }
    }

    fn read(engine: &Engine, run: &str, kind: Kind) -> Result<Option<Allocation<FWPM_FILTER0>>> {
        let mut filter = ptr::null_mut();
        let code = unsafe { FwpmFilterGetByKey0(engine.0, &key(run, kind as u8), &mut filter) };
        if code == FWP_E_FILTER_NOT_FOUND.0 as u32 {
            return Ok(None);
        }
        check(code, "Read lab filter")?;
        if filter.is_null() {
            return Err("WFP returned an empty lab filter".into());
        }
        Ok(Some(Allocation(filter)))
    }

    fn validate(
        filter: &FWPM_FILTER0,
        run: &str,
        kind: Kind,
        sid: PSID,
        persistent: bool,
    ) -> Result<()> {
        let expected = conditions(kind, sid);
        let valid = filter.filterKey == key(run, kind as u8)
            && filter.layerKey == layer(kind)
            && filter.subLayerKey == key(run, 101)
            && !filter.providerKey.is_null()
            && unsafe { *filter.providerKey == key(run, 100) }
            && filter.action.r#type == FWP_ACTION_BLOCK
            && (filter.flags.0 & FWPM_FILTER_FLAG_PERSISTENT.0 != 0) == persistent
            && filter.flags.0 & (FWPM_FILTER_FLAG_DISABLED.0 | FWPM_FILTER_FLAG_BOOTTIME.0) == 0
            && filter.numFilterConditions as usize == expected.len()
            && !filter.filterCondition.is_null();
        if valid {
            let actual =
                unsafe { std::slice::from_raw_parts(filter.filterCondition, expected.len()) };
            if expected
                .iter()
                .all(|e| actual.iter().filter(|a| same_condition(a, e)).count() == 1)
            {
                return Ok(());
            }
        }
        Err("Lab package policy readback did not match its exact scope".into())
    }

    fn add(engine: &Engine, run: &str, kind: Kind, sid: PSID, persistent: bool) -> Result<()> {
        if let Some(existing) = read(engine, run, kind)? {
            return validate(unsafe { &*existing.0 }, run, kind, sid, persistent);
        }
        let mut values = conditions(kind, sid);
        let mut provider = key(run, 100);
        let mut name: Vec<u16> = "BettBox AI offline package policy experiment\0"
            .encode_utf16()
            .collect();
        let filter = FWPM_FILTER0 {
            filterKey: key(run, kind as u8),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            flags: if persistent {
                FWPM_FILTER_FLAG_PERSISTENT
            } else {
                FWPM_FILTER_FLAGS(0)
            },
            providerKey: &mut provider,
            layerKey: layer(kind),
            subLayerKey: key(run, 101),
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 15 },
            },
            numFilterConditions: values.len() as u32,
            filterCondition: values.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };
        unsafe {
            check(
                FwpmFilterAdd0(engine.0, &filter, PSECURITY_DESCRIPTOR::default(), None),
                "Add lab package block",
            )
        }
    }

    fn verify(engine: &Engine, run: &str, sid: PSID, held: bool, persistent: bool) -> Result<()> {
        validate_container(engine, run, persistent)?;
        for kind in kinds(held) {
            let filter = read(engine, run, kind)?.ok_or("Lab package policy is incomplete")?;
            validate(unsafe { &*filter.0 }, run, kind, sid, persistent)?;
        }
        if !held && read(engine, run, Kind::HoldV4)?.is_some() {
            return Err("Lab package is still held".into());
        }
        Ok(())
    }

    fn synchronize(
        engine: &Engine,
        run: &str,
        sid: PSID,
        held: bool,
        persistent: bool,
        pause_before_commit: bool,
    ) -> Result<()> {
        let transaction = Transaction::begin(engine)?;
        ensure_container(engine, run, persistent)?;
        for kind in kinds(held) {
            add(engine, run, kind, sid, persistent)?;
        }
        for kind in kinds(held) {
            let filter = read(engine, run, kind)?.ok_or("Lab package policy is incomplete")?;
            validate(unsafe { &*filter.0 }, run, kind, sid, persistent)?;
        }
        if !held {
            if let Some(hold) = read(engine, run, Kind::HoldV4)? {
                validate(unsafe { &*hold.0 }, run, Kind::HoldV4, sid, persistent)?;
                unsafe {
                    check(
                        FwpmFilterDeleteByKey0(engine.0, &key(run, Kind::HoldV4 as u8)),
                        "Release lab hold",
                    )?;
                }
            }
        }
        if pause_before_commit {
            let root = std::path::PathBuf::from(format!(
                r"C:\BettBox-AI-Acceptance\AppContainerControl\{run}"
            ));
            fs::write(root.join("policy.transaction.ready"), b"uncommitted")?;
            std::thread::sleep(Duration::from_secs(30));
            return Err("The finite uncommitted lab transaction expired".into());
        }
        transaction.commit()?;
        verify(engine, run, sid, held, persistent)
    }

    fn provider(engine: &Engine, run: &str) -> Result<Option<Allocation<FWPM_PROVIDER0>>> {
        let mut value = ptr::null_mut();
        let code = unsafe { FwpmProviderGetByKey0(engine.0, &key(run, 100), &mut value) };
        if code == FWP_E_PROVIDER_NOT_FOUND.0 as u32 {
            return Ok(None);
        }
        check(code, "Read lab provider")?;
        if value.is_null() {
            return Err("WFP returned an empty lab provider".into());
        }
        Ok(Some(Allocation(value)))
    }

    fn validate_container(engine: &Engine, run: &str, persistent: bool) -> Result<()> {
        let value = provider(engine, run)?.ok_or("The lab provider is missing")?;
        let value = unsafe { &*value.0 };
        let flags = if persistent {
            FWPM_PROVIDER_FLAG_PERSISTENT
        } else {
            0
        };
        let service_matches = if persistent {
            !value.serviceName.is_null()
                && unsafe { value.serviceName.to_string()? } == "BettBoxAIGuardService"
        } else {
            value.serviceName.is_null()
        };
        if value.providerKey != key(run, 100) || value.flags != flags || !service_matches {
            return Err("Lab provider persistence or service readback mismatch".into());
        }
        let mut value = ptr::null_mut();
        unsafe {
            check(
                FwpmSubLayerGetByKey0(engine.0, &key(run, 101), &mut value),
                "Read lab sublayer",
            )?;
        }
        if value.is_null() {
            return Err("WFP returned an empty lab sublayer".into());
        }
        let value = Allocation(value);
        let value = unsafe { &*value.0 };
        let flags = if persistent {
            FWPM_SUBLAYER_FLAG_PERSISTENT
        } else {
            0
        };
        if value.subLayerKey != key(run, 101)
            || value.flags != flags
            || value.weight != sublayer_weight(run)
            || value.providerKey.is_null()
            || unsafe { *value.providerKey != key(run, 100) }
        {
            return Err(format!(
                "Lab sublayer persistence or ownership readback mismatch flags={} expected={} weight={} key={:?} expected_key={:?} provider={:?}",
                value.flags, flags, value.weight, value.subLayerKey, key(run, 101),
                unsafe { value.providerKey.as_ref() }
            ).into());
        }
        Ok(())
    }

    fn ensure_container(engine: &Engine, run: &str, persistent: bool) -> Result<()> {
        let mut provider_key = key(run, 100);
        let mut name: Vec<u16> = "BettBox AI offline package experiment\0"
            .encode_utf16()
            .collect();
        let mut service: Vec<u16> = "BettBoxAIGuardService\0".encode_utf16().collect();
        let provider = FWPM_PROVIDER0 {
            providerKey: provider_key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            flags: if persistent {
                FWPM_PROVIDER_FLAG_PERSISTENT
            } else {
                0
            },
            serviceName: if persistent {
                PWSTR(service.as_mut_ptr())
            } else {
                PWSTR::null()
            },
            ..Default::default()
        };
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: key(run, 101),
            providerKey: &mut provider_key,
            flags: if persistent {
                FWPM_SUBLAYER_FLAG_PERSISTENT
            } else {
                0
            },
            weight: sublayer_weight(run),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            ..Default::default()
        };
        unsafe {
            let code = FwpmProviderAdd0(engine.0, &provider, PSECURITY_DESCRIPTOR::default());
            if code != FWP_E_ALREADY_EXISTS.0 as u32 {
                check(code, "Add lab provider")?;
            }
            let code = FwpmSubLayerAdd0(engine.0, &sublayer, PSECURITY_DESCRIPTOR::default());
            if code != FWP_E_ALREADY_EXISTS.0 as u32 {
                check(code, "Add lab sublayer")?;
            }
        }
        validate_container(engine, run, persistent)
    }

    fn cleanup(engine: &Engine, run: &str, sid: PSID) -> Result<()> {
        let transaction = Transaction::begin(engine)?;
        if provider(engine, run)?.is_some() {
            validate_container(engine, run, true)?;
            // Only exact keys and conditions owned by this run can be removed.
            for kind in kinds(true) {
                if let Some(filter) = read(engine, run, kind)? {
                    validate(unsafe { &*filter.0 }, run, kind, sid, true)?;
                    unsafe {
                        check(
                            FwpmFilterDeleteByKey0(engine.0, &key(run, kind as u8)),
                            "Delete owned lab filter",
                        )?;
                    }
                }
            }
            unsafe {
                check(
                    FwpmSubLayerDeleteByKey0(engine.0, &key(run, 101)),
                    "Delete owned lab sublayer",
                )?;
                check(
                    FwpmProviderDeleteByKey0(engine.0, &key(run, 100)),
                    "Delete owned lab provider",
                )?;
            }
        }
        transaction.commit()?;
        if provider(engine, run)?.is_some() {
            return Err("The owned lab provider remained after cleanup".into());
        }
        for kind in kinds(true) {
            if read(engine, run, kind)?.is_some() {
                return Err("An owned lab filter remained after cleanup".into());
            }
        }
        Ok(())
    }

    fn status(root: &Path, held: bool, persistent: bool) -> Result<()> {
        fs::write(
            root.join("policy.status.json"),
            serde_json::to_vec(&serde_json::json!({
                "phase": if held {"held"} else {"active"}, "readback_verified": true,
                "dynamic_lab_policy": !persistent, "persistent_lab_policy": persistent,
                "production_protection": false,
                "filter_count": kinds(held).len(), "pid": std::process::id(),
            }))?,
        )?;
        Ok(())
    }

    pub(super) fn run() -> Result<()> {
        // All host and ownership checks precede SID derivation and WFP access.
        if std::env::var("COMPUTERNAME").as_deref() != Ok("AI-GUARD-PRO")
            || std::env::var("BETTBOX_AI_OFFLINE_LAB").as_deref() != Ok("1")
        {
            return Err("This policy experiment requires the disposable protected guest".into());
        }
        let args: Vec<String> = std::env::args().collect();
        if !(2..=3).contains(&args.len()) || !valid_run_id(&args[1]) {
            return Err(
                "Expected a fixed lab run identifier and optional persistent operation".into(),
            );
        }
        let action =
            action(args.get(2).map(String::as_str)).ok_or("Unknown lab policy operation")?;
        let persistent = action != Action::Dynamic;
        let run = &args[1];
        let evidence_root =
            std::path::PathBuf::from(format!(r"C:\BettBox-AI-Acceptance\Protocol\{run}"));
        let root = std::path::PathBuf::from(format!(
            r"C:\BettBox-AI-Acceptance\AppContainerControl\{run}"
        ));
        let name = format!("BettBoxAI.Lab.{run}");
        if !root.is_dir()
            || fs::read_to_string(evidence_root.join("appcontainer.owned"))? != name
            || !Path::new(&format!(
                r"C:\BettBox-AI-Acceptance\AppContainer\{run}\Probe.exe"
            ))
            .is_file()
        {
            return Err("The run does not own a prepared lab profile".into());
        }
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let mut sid = PSID::default();
        let hr =
            unsafe { DeriveAppContainerSidFromAppContainerName(PCWSTR(wide.as_ptr()), &mut sid) };
        if hr < 0 || sid.is_invalid() {
            return Err(format!("Derive lab package SID failed {hr}").into());
        }
        let sid = Sid(sid);
        let mut handle = HANDLE::default();
        let session = FWPM_SESSION0 {
            sessionKey: key(run, 102),
            flags: if persistent {
                0
            } else {
                FWPM_SESSION_FLAG_DYNAMIC
            },
            txnWaitTimeoutInMSec: 2000,
            ..Default::default()
        };
        unsafe {
            check(
                FwpmEngineOpen0(
                    PCWSTR::null(),
                    RPC_C_AUTHN_WINNT,
                    None,
                    Some(&session),
                    &mut handle,
                ),
                "Open lab policy engine",
            )?;
        }
        let engine = Engine(handle);
        if persistent {
            if action == Action::Cleanup {
                cleanup(&engine, run, sid.0)?;
                fs::write(root.join("policy.cleaned.json"), b"{\"removed\":true,\"readback_verified\":true,\"production_protection\":false}")?;
                return Ok(());
            }
            let held = matches!(action, Action::Held | Action::ReadHeld);
            if matches!(action, Action::ReadHeld | Action::ReadActive) {
                verify(&engine, run, sid.0, held, true)?;
            } else {
                if !held && provider(&engine, run)?.is_none() {
                    return Err("An explicit persistent hold must exist before release".into());
                }
                synchronize(
                    &engine,
                    run,
                    sid.0,
                    held,
                    true,
                    action == Action::PauseActive,
                )?;
            }
            status(&root, held, true)?;
            return Ok(());
        }
        let mut held = true;
        synchronize(&engine, run, sid.0, held, false, false)?;
        status(&root, held, false)?;
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(900) {
            if root.join("policy.stop").is_file() {
                return Ok(());
            }
            let request = fs::read_to_string(root.join("policy.request")).unwrap_or_default();
            let desired = match request.trim() {
                "" => held,
                "held" => true,
                "active" => false,
                _ => return Err("Unknown lab policy request".into()),
            };
            if desired != held {
                synchronize(&engine, run, sid.0, desired, false, false)?;
                held = desired;
                status(&root, held, false)?;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err("Lab policy lifetime exceeded 15 minutes".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_requires_an_explicit_bounded_operation() {
        assert_eq!(action(None), Some(Action::Dynamic));
        assert_eq!(action(Some("persistent-held")), Some(Action::Held));
        assert_eq!(action(Some("persistent-read-held")), Some(Action::ReadHeld));
        assert_eq!(action(Some("persistent-cleanup")), Some(Action::Cleanup));
        assert_eq!(action(Some("cleanup-all")), None);
        assert_eq!(action(Some("persistent")), None);
    }

    #[test]
    fn run_identity_cannot_select_arbitrary_paths_or_profiles() {
        assert!(valid_run_id("20261221T120000Z"));
        for invalid in [
            "",
            "..",
            "20261221T120000Z/..",
            "20261221T12000Z",
            "20261221t120000Z",
            "20261221T12000AZ",
        ] {
            assert!(!valid_run_id(invalid), "{invalid}");
        }
    }

    #[test]
    fn active_policy_keeps_only_ipv4_tcp_on_the_fixed_loopback_port() {
        assert_eq!(
            kinds(false),
            vec![
                Kind::NonLoopbackV4,
                Kind::OtherPortV4,
                Kind::NonTcpV4,
                Kind::AllV6
            ]
        );
    }

    #[test]
    fn held_policy_adds_a_complete_ipv4_block_without_removing_the_base() {
        let mut expected = kinds(false);
        expected.push(Kind::HoldV4);
        assert_eq!(kinds(true), expected);
    }
}
