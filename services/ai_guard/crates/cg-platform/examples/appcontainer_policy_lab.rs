//! Offline-guest feasibility helper. Never installed by the product package.
//!
//! Dynamic filters disappear when this helper exits. This deliberately bounded
//! experiment is not a production fail-closed service or application launcher.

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
            Foundation::{FWP_E_FILTER_NOT_FOUND, HANDLE},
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

    fn validate(filter: &FWPM_FILTER0, run: &str, kind: Kind, sid: PSID) -> Result<()> {
        let expected = conditions(kind, sid);
        let valid = filter.filterKey == key(run, kind as u8)
            && filter.layerKey == layer(kind)
            && filter.subLayerKey == key(run, 101)
            && !filter.providerKey.is_null()
            && unsafe { *filter.providerKey == key(run, 100) }
            && filter.action.r#type == FWP_ACTION_BLOCK
            && filter.flags.0 & FWPM_FILTER_FLAG_PERSISTENT.0 == 0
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

    fn add(engine: &Engine, run: &str, kind: Kind, sid: PSID) -> Result<()> {
        if let Some(existing) = read(engine, run, kind)? {
            return validate(unsafe { &*existing.0 }, run, kind, sid);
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

    fn verify(engine: &Engine, run: &str, sid: PSID, held: bool) -> Result<()> {
        for kind in kinds(held) {
            let filter = read(engine, run, kind)?.ok_or("Lab package policy is incomplete")?;
            validate(unsafe { &*filter.0 }, run, kind, sid)?;
        }
        if !held && read(engine, run, Kind::HoldV4)?.is_some() {
            return Err("Lab package is still held".into());
        }
        Ok(())
    }

    fn synchronize(engine: &Engine, run: &str, sid: PSID, held: bool) -> Result<()> {
        let transaction = Transaction::begin(engine)?;
        for kind in kinds(held) {
            add(engine, run, kind, sid)?;
        }
        for kind in kinds(held) {
            let filter = read(engine, run, kind)?.ok_or("Lab package policy is incomplete")?;
            validate(unsafe { &*filter.0 }, run, kind, sid)?;
        }
        if !held {
            if let Some(hold) = read(engine, run, Kind::HoldV4)? {
                validate(unsafe { &*hold.0 }, run, Kind::HoldV4, sid)?;
                unsafe {
                    check(
                        FwpmFilterDeleteByKey0(engine.0, &key(run, Kind::HoldV4 as u8)),
                        "Release lab hold",
                    )?;
                }
            }
        }
        transaction.commit()?;
        verify(engine, run, sid, held)
    }

    fn status(root: &Path, held: bool) -> Result<()> {
        fs::write(
            root.join("policy.status.json"),
            serde_json::to_vec(&serde_json::json!({
                "phase": if held {"held"} else {"active"}, "readback_verified": true,
                "dynamic_lab_policy": true, "production_protection": false,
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
        if args.len() != 2 || !valid_run_id(&args[1]) {
            return Err("Expected one fixed lab run identifier".into());
        }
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
            flags: FWPM_SESSION_FLAG_DYNAMIC,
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
                "Open dynamic lab engine",
            )?;
        }
        let engine = Engine(handle);
        let transaction = Transaction::begin(&engine)?;
        let mut provider_key = key(run, 100);
        let mut name: Vec<u16> = "BettBox AI offline package experiment\0"
            .encode_utf16()
            .collect();
        let provider = FWPM_PROVIDER0 {
            providerKey: provider_key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            ..Default::default()
        };
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: key(run, 101),
            providerKey: &mut provider_key,
            weight: 0x7fff,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            ..Default::default()
        };
        unsafe {
            check(
                FwpmProviderAdd0(engine.0, &provider, PSECURITY_DESCRIPTOR::default()),
                "Add lab provider",
            )?;
            check(
                FwpmSubLayerAdd0(engine.0, &sublayer, PSECURITY_DESCRIPTOR::default()),
                "Add lab sublayer",
            )?;
        }
        transaction.commit()?;
        let mut held = true;
        synchronize(&engine, run, sid.0, held)?;
        status(&root, held)?;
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
                synchronize(&engine, run, sid.0, desired)?;
                held = desired;
                status(&root, held)?;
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
