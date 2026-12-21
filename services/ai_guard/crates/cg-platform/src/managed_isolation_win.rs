//! Service-owned package policy for applications created in the fixed AppContainer.
//! This policy does not place existing processes into an AppContainer.

use crate::traits::PlatformResult;

pub const MANAGED_ISOLATION_PROFILE: &str = "BettBoxAI.Guarded.v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsolationIdentity {
    pub profile_name: &'static str,
    pub package_sid: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    NonLoopbackV4 = 0,
    OtherPortV4 = 1,
    NonTcpV4 = 2,
    AllV6 = 3,
    HoldV4 = 4,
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

/// Derives a fixed package SID without creating a profile or changing policy.
pub fn identity() -> PlatformResult<IsolationIdentity> {
    native::identity()
}

/// Installs persistent package blocking. Closing this caller retains the policy.
pub fn hold() -> PlatformResult<()> {
    native::synchronize(true)
}

/// Releases only the full hold after verifying every persistent base condition.
pub fn release() -> PlatformResult<()> {
    native::synchronize(false)
}

pub fn verify(held: bool) -> PlatformResult<()> {
    native::verify(held)
}

/// Grants the fixed package access to loopback only after verifying its base
/// WFP restrictions. No other loopback exemption is replaced or removed.
pub fn enable_loopback() -> PlatformResult<()> {
    native::enable_loopback()
}

#[cfg(not(windows))]
mod native {
    use super::*;
    use crate::traits::PlatformError;
    pub(super) fn identity() -> PlatformResult<IsolationIdentity> {
        Err(PlatformError::unsupported(
            "managed_isolation",
            "Windows AppContainer is required",
        ))
    }
    pub(super) fn synchronize(_: bool) -> PlatformResult<()> {
        identity().map(|_| ())
    }
    pub(super) fn verify(_: bool) -> PlatformResult<()> {
        synchronize(true)
    }
    pub(super) fn enable_loopback() -> PlatformResult<()> {
        identity().map(|_| ())
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use crate::{managed_egress_win::MANAGED_PROXY_PORT, traits::PlatformError};
    use sha2::{Digest, Sha256};
    use std::{ffi::c_void, ptr};
    use windows::{
        core::{GUID, PCWSTR, PWSTR},
        Win32::{
            Foundation::{LocalFree, FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, HANDLE, HLOCAL},
            NetworkManagement::WindowsFilteringPlatform::*,
            NetworkManagement::WindowsFirewall::NetworkIsolationGetAppContainerConfig,
            Security::{
                Authorization::ConvertSidToStringSidW, EqualSid, FreeSid, IsValidSid,
                PSECURITY_DESCRIPTOR, PSID, SID, SID_AND_ATTRIBUTES,
            },
            System::{
                Memory::{GetProcessHeap, HeapFree, HEAP_FLAGS},
                Rpc::RPC_C_AUTHN_WINNT,
                SystemInformation::GetSystemDirectoryW,
            },
        },
    };

    const PROVIDER: GUID = GUID::from_u128(0x0e658ee0_6071_4e33_a842_39f30d9eef86);
    const SUBLAYER: GUID = GUID::from_u128(0x32c4a415_64fa_4ad6_92bf_9c1b97df59c3);
    const SUBLAYER_WEIGHT: u16 = 0x6fa2;
    const SERVICE: &str = "BettBoxAIGuardService";

    #[link(name = "userenv")]
    extern "system" {
        fn DeriveAppContainerSidFromAppContainerName(name: PCWSTR, sid: *mut PSID) -> i32;
    }

    fn check(code: u32, context: &str) -> PlatformResult<()> {
        if code == 0 {
            Ok(())
        } else {
            Err(PlatformError::Com {
                code: code as i32,
                context: context.into(),
            })
        }
    }

    struct Sid(PSID);
    impl Sid {
        fn derive() -> PlatformResult<Self> {
            let name: Vec<u16> = MANAGED_ISOLATION_PROFILE
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let mut value = PSID::default();
            let result = unsafe {
                DeriveAppContainerSidFromAppContainerName(PCWSTR(name.as_ptr()), &mut value)
            };
            if result < 0 {
                return Err(PlatformError::Com {
                    code: result,
                    context: "Derive managed package identity".into(),
                });
            }
            let sid = Self(value);
            if sid.0.is_invalid() || !unsafe { IsValidSid(sid.0).as_bool() } {
                return Err(PlatformError::Io("Managed package SID is invalid".into()));
            }
            Ok(sid)
        }
    }
    impl Drop for Sid {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    FreeSid(self.0);
                }
            }
        }
    }
    struct LocalString(PWSTR);
    impl Drop for LocalString {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.0 .0.cast()));
                }
            }
        }
    }

    pub(super) fn identity() -> PlatformResult<IsolationIdentity> {
        let sid = Sid::derive()?;
        let mut text = PWSTR::null();
        unsafe { ConvertSidToStringSidW(sid.0, &mut text) }
            .map_err(|_| PlatformError::Io("Cannot format managed package SID".into()))?;
        let text = LocalString(text);
        let value = unsafe { text.0.to_string() }
            .map_err(|_| PlatformError::Io("Invalid managed package SID text".into()))?;
        if !value.starts_with("S-1-15-2-") || value.split('-').count() != 11 {
            return Err(PlatformError::Io(
                "Unexpected managed package SID scope".into(),
            ));
        }
        Ok(IsolationIdentity {
            profile_name: MANAGED_ISOLATION_PROFILE,
            package_sid: value,
        })
    }

    struct LoopbackConfig {
        count: u32,
        entries: *mut SID_AND_ATTRIBUTES,
        heap: HANDLE,
    }
    impl Drop for LoopbackConfig {
        fn drop(&mut self) {
            if self.entries.is_null() {
                return;
            }
            unsafe {
                for index in 0..self.count as usize {
                    let sid = (*self.entries.add(index)).Sid;
                    if !sid.is_invalid() {
                        let _ = HeapFree(self.heap, HEAP_FLAGS(0), Some(sid.0));
                    }
                }
                let _ = HeapFree(self.heap, HEAP_FLAGS(0), Some(self.entries.cast()));
            }
        }
    }

    fn loopback_contains(sid: PSID) -> PlatformResult<bool> {
        let mut config = LoopbackConfig {
            count: 0,
            entries: ptr::null_mut(),
            heap: unsafe { GetProcessHeap() }
                .map_err(|_| PlatformError::Io("Cannot read the process heap".into()))?,
        };
        check(
            unsafe {
                NetworkIsolationGetAppContainerConfig(&mut config.count, &mut config.entries)
            },
            "Read managed loopback configuration",
        )?;
        if config.count > 65_536 || (config.count != 0 && config.entries.is_null()) {
            return Err(PlatformError::Io(
                "Invalid loopback configuration size".into(),
            ));
        }
        for index in 0..config.count as usize {
            let candidate = unsafe { (*config.entries.add(index)).Sid };
            if !candidate.is_invalid()
                && unsafe { IsValidSid(candidate).as_bool() }
                && unsafe { EqualSid(candidate, sid).is_ok() }
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn enable_loopback() -> PlatformResult<()> {
        use std::{
            os::windows::process::CommandExt,
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        // Loopback remains constrained by the persistent fixed-SID WFP base.
        verify(false)?;
        let sid = Sid::derive()?;
        if loopback_contains(sid.0)? {
            return Ok(());
        }
        let mut system = [0u16; 32_768];
        let length = unsafe { GetSystemDirectoryW(Some(&mut system)) } as usize;
        if length == 0 || length >= system.len() {
            return Err(PlatformError::Io(
                "Cannot locate the system directory".into(),
            ));
        }
        let executable = std::path::PathBuf::from(
            String::from_utf16(&system[..length])
                .map_err(|_| PlatformError::Io("Invalid system directory".into()))?,
        )
        .join("CheckNetIsolation.exe");
        let identity = identity()?;
        let mut child = Command::new(executable)
            .args([
                "LoopbackExempt",
                "-a",
                &format!("-p={}", identity.package_sid),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .spawn()
            .map_err(|_| PlatformError::Io("Cannot configure managed loopback access".into()))?;
        let started = Instant::now();
        let successful = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) if started.elapsed() < Duration::from_secs(5) => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
            }
        };
        if !successful || !loopback_contains(sid.0)? {
            return Err(PlatformError::Io(
                "Managed loopback access was not verified".into(),
            ));
        }
        verify(false)
    }

    struct Engine(HANDLE);
    impl Engine {
        fn open() -> PlatformResult<Self> {
            let session = FWPM_SESSION0 {
                txnWaitTimeoutInMSec: 2000,
                ..Default::default()
            };
            let mut handle = HANDLE::default();
            unsafe {
                check(
                    FwpmEngineOpen0(
                        PCWSTR::null(),
                        RPC_C_AUTHN_WINNT,
                        None,
                        Some(&session),
                        &mut handle,
                    ),
                    "Open managed isolation policy",
                )?;
            }
            Ok(Self(handle))
        }
    }
    impl Drop for Engine {
        fn drop(&mut self) {
            unsafe {
                let _ = FwpmEngineClose0(self.0);
            }
        }
    }
    struct Transaction<'a> {
        engine: &'a Engine,
        committed: bool,
    }
    impl<'a> Transaction<'a> {
        fn begin(engine: &'a Engine) -> PlatformResult<Self> {
            unsafe {
                check(
                    FwpmTransactionBegin0(engine.0, 0),
                    "Begin managed isolation transaction",
                )?;
            }
            Ok(Self {
                engine,
                committed: false,
            })
        }
        fn commit(mut self) -> PlatformResult<()> {
            unsafe {
                check(
                    FwpmTransactionCommit0(self.engine.0),
                    "Commit managed isolation transaction",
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
    struct Allocation<T>(*mut T);
    impl<T> Drop for Allocation<T> {
        fn drop(&mut self) {
            unsafe {
                FwpmFreeMemory0(&mut self.0 as *mut *mut T as *mut *mut c_void);
            }
        }
    }

    fn key(kind: Kind) -> GUID {
        let mut hash = Sha256::new();
        hash.update(b"BettBoxAI managed isolation v1\0");
        hash.update(MANAGED_ISOLATION_PROFILE.as_bytes());
        hash.update(MANAGED_PROXY_PORT.to_be_bytes());
        hash.update([kind as u8]);
        let digest = hash.finalize();
        GUID::from_u128(u128::from_be_bytes(
            digest[..16].try_into().expect("SHA256 prefix"),
        ))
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
                FWP_CONDITION_VALUE0_0 {
                    uint16: MANAGED_PROXY_PORT,
                },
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
    fn validate_filter(filter: &FWPM_FILTER0, kind: Kind, sid: PSID) -> PlatformResult<()> {
        let expected = conditions(kind, sid);
        let valid = filter.filterKey == key(kind)
            && filter.layerKey == layer(kind)
            && filter.subLayerKey == SUBLAYER
            && !filter.providerKey.is_null()
            && unsafe { *filter.providerKey == PROVIDER }
            && filter.action.r#type == FWP_ACTION_BLOCK
            // BFE returns INDEXED on these package filters even when omitted
            // during creation. It changes lookup performance only. Persistence
            // remains mandatory and every other flag remains rejected.
            && filter.flags.0 & !FWPM_FILTER_FLAG_INDEXED.0 == FWPM_FILTER_FLAG_PERSISTENT.0
            && filter.weight.r#type == FWP_UINT8
            && unsafe { filter.weight.Anonymous.uint8 == 15 }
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
        Err(PlatformError::Io(format!(
            "Managed isolation filter scope mismatch kind={kind:?} flags=0x{:08X} weight_type={:?} conditions={}",
            filter.flags.0, filter.weight.r#type, filter.numFilterConditions
        )))
    }
    fn validate_provider(value: &FWPM_PROVIDER0) -> PlatformResult<()> {
        if value.providerKey == PROVIDER
            && value.flags == FWPM_PROVIDER_FLAG_PERSISTENT
            && !value.serviceName.is_null()
            && unsafe { value.serviceName.to_string() }.ok().as_deref() == Some(SERVICE)
        {
            return Ok(());
        }
        Err(PlatformError::Io(
            "Managed isolation provider is disabled or has a different service identity".into(),
        ))
    }
    fn validate_sublayer(value: &FWPM_SUBLAYER0) -> PlatformResult<()> {
        if value.subLayerKey == SUBLAYER
            && !value.providerKey.is_null()
            && unsafe { *value.providerKey == PROVIDER }
            && value.flags == FWPM_SUBLAYER_FLAG_PERSISTENT
            && value.weight == SUBLAYER_WEIGHT
        {
            return Ok(());
        }
        Err(PlatformError::Io(
            "Managed isolation sublayer readback did not match".into(),
        ))
    }
    fn verify_container(engine: &Engine) -> PlatformResult<()> {
        let mut provider = ptr::null_mut();
        unsafe {
            check(
                FwpmProviderGetByKey0(engine.0, &PROVIDER, &mut provider),
                "Read managed isolation provider",
            )?;
        }
        let provider = Allocation(provider);
        if provider.0.is_null() {
            return Err(PlatformError::Io(
                "Managed isolation provider is missing".into(),
            ));
        }
        validate_provider(unsafe { &*provider.0 })?;
        let mut sublayer = ptr::null_mut();
        unsafe {
            check(
                FwpmSubLayerGetByKey0(engine.0, &SUBLAYER, &mut sublayer),
                "Read managed isolation sublayer",
            )?;
        }
        let sublayer = Allocation(sublayer);
        if sublayer.0.is_null() {
            return Err(PlatformError::Io(
                "Managed isolation sublayer is missing".into(),
            ));
        }
        validate_sublayer(unsafe { &*sublayer.0 })
    }
    fn ensure_container(engine: &Engine) -> PlatformResult<()> {
        let mut provider_key = PROVIDER;
        let mut name: Vec<u16> = "BettBox AI managed AppContainer protection\0"
            .encode_utf16()
            .collect();
        let mut service: Vec<u16> = SERVICE.encode_utf16().chain(Some(0)).collect();
        let provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            serviceName: PWSTR(service.as_mut_ptr()),
            ..Default::default()
        };
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            providerKey: &mut provider_key,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            weight: SUBLAYER_WEIGHT,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            ..Default::default()
        };
        unsafe {
            let code = FwpmProviderAdd0(engine.0, &provider, PSECURITY_DESCRIPTOR::default());
            if code != FWP_E_ALREADY_EXISTS.0 as u32 {
                check(code, "Create managed isolation provider")?;
            }
            let code = FwpmSubLayerAdd0(engine.0, &sublayer, PSECURITY_DESCRIPTOR::default());
            if code != FWP_E_ALREADY_EXISTS.0 as u32 {
                check(code, "Create managed isolation sublayer")?;
            }
        }
        verify_container(engine)
    }
    fn read_filter(
        engine: &Engine,
        kind: Kind,
    ) -> PlatformResult<Option<Allocation<FWPM_FILTER0>>> {
        let mut value = ptr::null_mut();
        let code = unsafe { FwpmFilterGetByKey0(engine.0, &key(kind), &mut value) };
        if code == FWP_E_FILTER_NOT_FOUND.0 as u32 {
            return Ok(None);
        }
        check(code, "Read managed isolation filter")?;
        if value.is_null() {
            return Err(PlatformError::Io(
                "Managed isolation filter read returned no value".into(),
            ));
        }
        Ok(Some(Allocation(value)))
    }
    fn ensure_filter(engine: &Engine, kind: Kind, sid: PSID) -> PlatformResult<()> {
        if let Some(filter) = read_filter(engine, kind)? {
            return validate_filter(unsafe { &*filter.0 }, kind, sid);
        }
        let mut provider = PROVIDER;
        let mut name: Vec<u16> = "BettBox AI package protection\0".encode_utf16().collect();
        let mut conditions = conditions(kind, sid);
        let filter = FWPM_FILTER0 {
            filterKey: key(kind),
            providerKey: &mut provider,
            layerKey: layer(kind),
            subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            flags: FWPM_FILTER_FLAG_PERSISTENT,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 15 },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };
        unsafe {
            check(
                FwpmFilterAdd0(engine.0, &filter, PSECURITY_DESCRIPTOR::default(), None),
                "Create managed isolation filter",
            )?;
        }
        let filter = read_filter(engine, kind)?
            .ok_or_else(|| PlatformError::Io("New managed isolation filter is missing".into()))?;
        validate_filter(unsafe { &*filter.0 }, kind, sid)
    }
    fn verify_base(engine: &Engine, sid: PSID) -> PlatformResult<()> {
        verify_container(engine)?;
        for kind in kinds(false) {
            let filter = read_filter(engine, kind)?.ok_or_else(|| {
                PlatformError::Io("Managed isolation base filter is missing".into())
            })?;
            validate_filter(unsafe { &*filter.0 }, kind, sid)?;
        }
        Ok(())
    }
    fn verify_on(engine: &Engine, sid: PSID, held: bool) -> PlatformResult<()> {
        verify_base(engine, sid)?;
        match (read_filter(engine, Kind::HoldV4)?, held) {
            (Some(filter), true) => validate_filter(unsafe { &*filter.0 }, Kind::HoldV4, sid),
            (None, false) => Ok(()),
            _ => Err(PlatformError::Io(
                "Managed isolation hold state did not match".into(),
            )),
        }
    }
    pub(super) fn synchronize(held: bool) -> PlatformResult<()> {
        let sid = Sid::derive()?;
        let engine = Engine::open()?;
        let transaction = Transaction::begin(&engine)?;
        if held {
            ensure_container(&engine)?;
            for kind in kinds(true) {
                ensure_filter(&engine, kind, sid.0)?;
            }
        } else {
            verify_base(&engine, sid.0)?;
            if let Some(filter) = read_filter(&engine, Kind::HoldV4)? {
                validate_filter(unsafe { &*filter.0 }, Kind::HoldV4, sid.0)?;
                unsafe {
                    check(
                        FwpmFilterDeleteByKey0(engine.0, &key(Kind::HoldV4)),
                        "Release exact managed isolation hold",
                    )?;
                }
            }
        }
        transaction.commit()?;
        verify_on(&engine, sid.0, held)
    }
    pub(super) fn verify(held: bool) -> PlatformResult<()> {
        let sid = Sid::derive()?;
        let engine = Engine::open()?;
        verify_on(&engine, sid.0, held)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn sample(
            kind: Kind,
            provider: &mut GUID,
            conditions: &mut [FWPM_FILTER_CONDITION0],
        ) -> FWPM_FILTER0 {
            FWPM_FILTER0 {
                filterKey: key(kind),
                providerKey: provider,
                layerKey: layer(kind),
                subLayerKey: SUBLAYER,
                flags: FWPM_FILTER_FLAG_PERSISTENT,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 15 },
                },
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    ..Default::default()
                },
                ..Default::default()
            }
        }

        #[test]
        fn bfe_indexing_does_not_change_the_persistent_block_scope() {
            let sid = Sid::derive().unwrap();
            for kind in kinds(true) {
                let mut provider = PROVIDER;
                let mut rules = conditions(kind, sid.0);
                let mut filter = sample(kind, &mut provider, &mut rules);
                filter.flags |= FWPM_FILTER_FLAG_INDEXED;
                assert!(validate_filter(&filter, kind, sid.0).is_ok());
                for rejected in [
                    FWPM_FILTER_FLAG_DISABLED,
                    FWPM_FILTER_FLAG_BOOTTIME,
                    FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT,
                    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                    FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED,
                    FWPM_FILTER_FLAGS(0x80000000),
                ] {
                    filter.flags =
                        FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_INDEXED | rejected;
                    assert!(validate_filter(&filter, kind, sid.0).is_err());
                }
                filter.flags = FWPM_FILTER_FLAG_INDEXED;
                assert!(validate_filter(&filter, kind, sid.0).is_err());
            }
        }

        #[test]
        fn rejected_filter_reports_its_native_scope_without_exposing_user_data() {
            let sid = Sid::derive().unwrap();
            let mut provider = PROVIDER;
            let kind = Kind::HoldV4;
            let mut rules = conditions(kind, sid.0);
            let mut filter = sample(kind, &mut provider, &mut rules);
            filter.flags |= FWPM_FILTER_FLAG_DISABLED;
            let message = validate_filter(&filter, kind, sid.0)
                .unwrap_err()
                .to_string();
            assert!(message.contains("kind=HoldV4"));
            assert!(message.contains("flags=0x"));
            assert!(message.contains("conditions=1"));
            assert!(!message.contains("S-1-"));
        }

        #[test]
        fn every_package_filter_has_exact_enabled_scope_and_block_action() {
            let sid = Sid::derive().unwrap();
            for kind in kinds(true) {
                let mut provider = PROVIDER;
                let mut conditions = conditions(kind, sid.0);
                let mut filter = sample(kind, &mut provider, &mut conditions);
                assert!(validate_filter(&filter, kind, sid.0).is_ok());
                filter.flags |= FWPM_FILTER_FLAG_DISABLED;
                assert!(validate_filter(&filter, kind, sid.0).is_err());
                filter.flags = FWPM_FILTER_FLAGS(0);
                assert!(validate_filter(&filter, kind, sid.0).is_err());
                filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
                filter.weight.Anonymous.uint8 = 14;
                assert!(validate_filter(&filter, kind, sid.0).is_err());
                filter.weight.Anonymous.uint8 = 15;
                filter.weight.r#type = FWP_EMPTY;
                assert!(validate_filter(&filter, kind, sid.0).is_err());
                filter.weight.r#type = FWP_UINT8;
                filter.action.r#type = FWP_ACTION_PERMIT;
                assert!(validate_filter(&filter, kind, sid.0).is_err());
                filter.action.r#type = FWP_ACTION_BLOCK;
                filter.layerKey = if kind == Kind::AllV6 {
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4
                } else {
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6
                };
                assert!(validate_filter(&filter, kind, sid.0).is_err());
            }
        }

        #[test]
        fn package_identity_and_condition_cardinality_cannot_be_substituted() {
            let sid = Sid::derive().unwrap();
            let name: Vec<u16> = "BettBoxAI.Guarded.UnitOther.v1\0".encode_utf16().collect();
            let mut other = PSID::default();
            assert!(
                unsafe {
                    DeriveAppContainerSidFromAppContainerName(PCWSTR(name.as_ptr()), &mut other)
                } >= 0
            );
            let other = Sid(other);
            let kind = Kind::OtherPortV4;
            let mut provider = PROVIDER;
            let mut rules = conditions(kind, sid.0);
            let mut filter = sample(kind, &mut provider, &mut rules);
            assert!(validate_filter(&filter, kind, sid.0).is_ok());
            assert!(validate_filter(&filter, kind, other.0).is_err());
            rules[0].conditionValue.Anonymous.sid = ptr::null_mut();
            assert!(validate_filter(&filter, kind, sid.0).is_err());
            rules[0] = conditions(kind, sid.0)[0];
            rules[0].matchType = FWP_MATCH_NOT_EQUAL;
            assert!(validate_filter(&filter, kind, sid.0).is_err());
            rules[0] = conditions(kind, sid.0)[0];
            rules[1] = rules[0];
            assert!(validate_filter(&filter, kind, sid.0).is_err());
            rules[1] = conditions(kind, sid.0)[1];
            filter.numFilterConditions = 1;
            assert!(validate_filter(&filter, kind, sid.0).is_err());
            filter.numFilterConditions = 3;
            assert!(validate_filter(&filter, kind, sid.0).is_err());
            filter.numFilterConditions = 2;
            filter.filterCondition = ptr::null_mut();
            assert!(validate_filter(&filter, kind, sid.0).is_err());
        }

        #[test]
        fn base_exceptions_cannot_expand_address_port_or_protocol() {
            let sid = Sid::derive().unwrap();
            for kind in [Kind::NonLoopbackV4, Kind::OtherPortV4, Kind::NonTcpV4] {
                let mut provider = PROVIDER;
                let mut rules = conditions(kind, sid.0);
                let filter = sample(kind, &mut provider, &mut rules);
                assert!(validate_filter(&filter, kind, sid.0).is_ok());
                rules[1].matchType = FWP_MATCH_EQUAL;
                assert!(validate_filter(&filter, kind, sid.0).is_err());
                rules[1].matchType = FWP_MATCH_NOT_EQUAL;
                match kind {
                    Kind::NonLoopbackV4 => rules[1].conditionValue.Anonymous.uint32 = 0,
                    Kind::OtherPortV4 => rules[1].conditionValue.Anonymous.uint16 = 7890,
                    Kind::NonTcpV4 => rules[1].conditionValue.Anonymous.uint8 = 17,
                    _ => unreachable!(),
                }
                assert!(validate_filter(&filter, kind, sid.0).is_err());
            }
        }

        #[test]
        fn package_provider_requires_its_enabled_named_service_identity() {
            let mut service: Vec<u16> = SERVICE.encode_utf16().chain(Some(0)).collect();
            let mut value = FWPM_PROVIDER0 {
                providerKey: PROVIDER,
                flags: FWPM_PROVIDER_FLAG_PERSISTENT,
                serviceName: PWSTR(service.as_mut_ptr()),
                ..Default::default()
            };
            assert!(validate_provider(&value).is_ok());
            value.flags |= FWPM_PROVIDER_FLAG_DISABLED;
            assert!(validate_provider(&value).is_err());
            value.flags = 0;
            assert!(validate_provider(&value).is_err());
            value.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
            value.serviceName = PWSTR::null();
            assert!(validate_provider(&value).is_err());
            let mut other: Vec<u16> = "OtherService\0".encode_utf16().collect();
            value.serviceName = PWSTR(other.as_mut_ptr());
            assert!(validate_provider(&value).is_err());
            value.serviceName = PWSTR(service.as_mut_ptr());
            value.providerKey = GUID::zeroed();
            assert!(validate_provider(&value).is_err());
        }

        #[test]
        fn package_sublayer_and_filter_keys_have_independent_exact_ownership() {
            let mut provider = PROVIDER;
            let mut value = FWPM_SUBLAYER0 {
                subLayerKey: SUBLAYER,
                providerKey: &mut provider,
                flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
                weight: SUBLAYER_WEIGHT,
                ..Default::default()
            };
            assert!(validate_sublayer(&value).is_ok());
            value.weight -= 1;
            assert!(validate_sublayer(&value).is_err());
            value.weight = SUBLAYER_WEIGHT;
            value.flags = 0;
            assert!(validate_sublayer(&value).is_err());
            value.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            value.providerKey = ptr::null_mut();
            assert!(validate_sublayer(&value).is_err());
            let keys = kinds(true)
                .into_iter()
                .map(|kind| key(kind).to_u128())
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(keys.len(), 5);
            assert_ne!(
                PROVIDER,
                GUID::from_u128(0x9ec8a6c3_c1b7_4254_a70c_c8684e6fd312)
            );
            assert_ne!(
                PROVIDER,
                GUID::from_u128(0x2dc48a5a_67e8_4ef7_80b9_26daeff7160c)
            );
        }

        #[test]
        fn filter_identity_and_provider_ownership_cannot_be_changed() {
            let sid = Sid::derive().unwrap();
            let kind = Kind::HoldV4;
            let mut provider = PROVIDER;
            let mut conditions = conditions(kind, sid.0);
            let mut filter = sample(kind, &mut provider, &mut conditions);
            assert!(validate_filter(&filter, kind, sid.0).is_ok());
            filter.filterKey = key(Kind::AllV6);
            assert!(validate_filter(&filter, kind, sid.0).is_err());
            filter.filterKey = key(kind);
            filter.subLayerKey = GUID::zeroed();
            assert!(validate_filter(&filter, kind, sid.0).is_err());
            filter.subLayerKey = SUBLAYER;
            provider = GUID::zeroed();
            assert_eq!(provider, GUID::zeroed());
            assert!(validate_filter(&filter, kind, sid.0).is_err());
            filter.providerKey = ptr::null_mut();
            assert!(validate_filter(&filter, kind, sid.0).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_policy_keeps_only_the_fixed_ipv4_tcp_loopback_entry() {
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
    fn held_policy_adds_a_full_ipv4_block_and_keeps_the_base() {
        let mut expected = kinds(false);
        expected.push(Kind::HoldV4);
        assert_eq!(kinds(true), expected);
    }

    #[test]
    fn profile_identity_is_fixed_bounded_and_cannot_select_a_user_profile() {
        assert_eq!(MANAGED_ISOLATION_PROFILE, "BettBoxAI.Guarded.v1");
        assert!(MANAGED_ISOLATION_PROFILE.len() <= 64);
        assert!(MANAGED_ISOLATION_PROFILE
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)));
    }

    #[cfg(windows)]
    #[test]
    fn package_identity_can_be_derived_without_creating_a_profile_or_writing_policy() {
        let first = identity().expect("SID derivation is a read-only Windows operation");
        let second = identity().unwrap();
        assert_eq!(first, second);
        assert_eq!(first.profile_name, MANAGED_ISOLATION_PROFILE);
        assert!(first.package_sid.starts_with("S-1-15-2-"));
        assert_eq!(first.package_sid.split('-').count(), 11);
    }
}
