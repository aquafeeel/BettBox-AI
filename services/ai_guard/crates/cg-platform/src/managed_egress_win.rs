//! Application-scoped WFP policy used by service-owned configuration changes.
//! Only block actions are installed. No filter grants traffic through another
//! firewall's policy, and no destructor removes persistent protection.

use std::path::PathBuf;

use crate::traits::{PlatformError, PlatformResult};

pub const MANAGED_PROXY_PORT: u16 = 17890;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    NonLoopbackV4 = 0,
    OtherPortV4 = 1,
    NonTcpV4 = 2,
    AllV6 = 3,
    HoldV4 = 4,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Spec {
    program: PathBuf,
    kind: Kind,
    port: u16,
}

fn specs(programs: &[PathBuf], held: bool) -> PlatformResult<Vec<Spec>> {
    if programs.is_empty() || programs.len() > 128 {
        return Err(PlatformError::InvalidInput(
            "Managed protection requires 1 to 128 programs".into(),
        ));
    }
    let mut result = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for path in programs {
        if !path.is_absolute()
            || !path
                .extension()
                .is_some_and(|v| v.eq_ignore_ascii_case("exe"))
        {
            return Err(PlatformError::InvalidInput(
                "Managed protection requires absolute executable paths".into(),
            ));
        }
        let normalized = crate::firewall_com::normalize_program_path(&path.to_string_lossy());
        if !seen.insert(normalized) {
            continue;
        }
        for kind in [
            Kind::NonLoopbackV4,
            Kind::OtherPortV4,
            Kind::NonTcpV4,
            Kind::AllV6,
        ] {
            result.push(Spec {
                program: path.clone(),
                kind,
                port: MANAGED_PROXY_PORT,
            });
        }
        if held {
            result.push(Spec {
                program: path.clone(),
                kind: Kind::HoldV4,
                port: MANAGED_PROXY_PORT,
            });
        }
    }
    Ok(result)
}

/// Installs and reads back persistent policy, including a complete application
/// hold on loopback. Existing base filters are never removed during an update.
pub fn hold(programs: &[PathBuf]) -> PlatformResult<()> {
    native::synchronize(&specs(programs, true)?, true)
}

/// Removes only this policy's hold filters after base-policy readback.
pub fn release(programs: &[PathBuf]) -> PlatformResult<()> {
    native::synchronize(&specs(programs, false)?, false)
}

pub fn verify(programs: &[PathBuf], held: bool) -> PlatformResult<()> {
    native::verify(&specs(programs, held)?, held)
}

#[cfg(not(windows))]
mod native {
    use super::*;
    pub(super) fn synchronize(_: &[Spec], _: bool) -> PlatformResult<()> {
        Err(PlatformError::unsupported(
            "managed_wfp",
            "Windows Filtering Platform is required",
        ))
    }
    pub(super) fn verify(_: &[Spec], _: bool) -> PlatformResult<()> {
        synchronize(&[], true)
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{ffi::c_void, os::windows::ffi::OsStrExt, ptr};
    use windows::{
        core::{GUID, PCWSTR, PWSTR},
        Win32::{
            Foundation::{FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, HANDLE},
            NetworkManagement::WindowsFilteringPlatform::*,
            Security::PSECURITY_DESCRIPTOR,
            System::Rpc::RPC_C_AUTHN_WINNT,
        },
    };

    const LEGACY_PROVIDER: GUID = GUID::from_u128(0x176ca9cc_635d_4663_a9ad_c8729081d41c);
    const LEGACY_SUBLAYER: GUID = GUID::from_u128(0x5908e8d1_751d_4abf_8c63_b621a686a4eb);
    const PROVIDER: GUID = GUID::from_u128(0x9ec8a6c3_c1b7_4254_a70c_c8684e6fd312);
    const SUBLAYER: GUID = GUID::from_u128(0xd56471f8_fa6e_44b1_88c4_9648d2998c09);
    const SUBLAYER_WEIGHT: u16 = 0x7ffe;
    const SERVICE: &str = "BettBoxAIGuardService";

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

    struct Engine(HANDLE);
    impl Engine {
        fn open() -> PlatformResult<Self> {
            let mut handle = HANDLE::default();
            let session = FWPM_SESSION0 {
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
                    "Open managed WFP engine",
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
                    "Begin managed WFP transaction",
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
                    "Commit managed WFP transaction",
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

    fn key(spec: &Spec) -> GUID {
        versioned_key(spec, false)
    }

    fn versioned_key(spec: &Spec, legacy: bool) -> GUID {
        let normalized =
            crate::firewall_com::normalize_program_path(&spec.program.to_string_lossy());
        let mut hash = Sha256::new();
        hash.update(if legacy {
            b"BettBoxAI managed WFP v1\0"
        } else {
            b"BettBoxAI managed WFP v2\0"
        });
        hash.update(normalized.as_bytes());
        hash.update([spec.kind as u8]);
        let digest = hash.finalize();
        GUID::from_u128(u128::from_be_bytes(
            digest[..16].try_into().expect("SHA256 prefix"),
        ))
    }

    fn app_id(spec: &Spec) -> PlatformResult<Allocation<FWP_BYTE_BLOB>> {
        let wide: Vec<u16> = spec
            .program
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut value = ptr::null_mut();
        unsafe {
            check(
                FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut value),
                "Resolve managed executable identity",
            )?;
        }
        if value.is_null() {
            return Err(PlatformError::Io(
                "WFP returned an empty executable identity".into(),
            ));
        }
        Ok(Allocation(value))
    }

    fn conditions(spec: &Spec, app: *mut FWP_BYTE_BLOB) -> Vec<FWPM_FILTER_CONDITION0> {
        let mut result = vec![FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app },
            },
        }];
        let extra = match spec.kind {
            Kind::NonLoopbackV4 => Some(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_NOT_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint32: 0x7f000001 },
                },
            }),
            Kind::OtherPortV4 => Some(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_NOT_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: spec.port },
                },
            }),
            Kind::NonTcpV4 => Some(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_NOT_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: 6 },
                },
            }),
            Kind::AllV6 | Kind::HoldV4 => None,
        };
        if let Some(value) = extra {
            result.push(value);
        }
        result
    }

    fn layer(spec: &Spec) -> GUID {
        if spec.kind == Kind::AllV6 {
            FWPM_LAYER_ALE_AUTH_CONNECT_V6
        } else {
            FWPM_LAYER_ALE_AUTH_CONNECT_V4
        }
    }

    fn ensure_container(engine: &Engine) -> PlatformResult<()> {
        let mut name: Vec<u16> = "BettBox AI managed protection\0".encode_utf16().collect();
        let mut service: Vec<u16> = SERVICE.encode_utf16().chain(Some(0)).collect();
        let mut provider = PROVIDER;
        unsafe {
            let value = FWPM_PROVIDER0 {
                providerKey: PROVIDER,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name.as_mut_ptr()),
                    ..Default::default()
                },
                flags: FWPM_PROVIDER_FLAG_PERSISTENT,
                serviceName: PWSTR(service.as_mut_ptr()),
                ..Default::default()
            };
            let code = FwpmProviderAdd0(engine.0, &value, PSECURITY_DESCRIPTOR::default());
            if code != FWP_E_ALREADY_EXISTS.0 as u32 {
                check(code, "Create managed WFP provider")?;
            }
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: SUBLAYER,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name.as_mut_ptr()),
                    ..Default::default()
                },
                flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
                providerKey: &mut provider,
                weight: SUBLAYER_WEIGHT,
                ..Default::default()
            };
            let code = FwpmSubLayerAdd0(engine.0, &sublayer, PSECURITY_DESCRIPTOR::default());
            if code != FWP_E_ALREADY_EXISTS.0 as u32 {
                check(code, "Create managed WFP sublayer")?;
            }
        }
        verify_container(engine)
    }

    fn validate_provider(value: &FWPM_PROVIDER0) -> PlatformResult<()> {
        if value.providerKey == PROVIDER
            && value.flags & FWPM_PROVIDER_FLAG_PERSISTENT != 0
            && value.flags & FWPM_PROVIDER_FLAG_DISABLED == 0
            && !value.serviceName.is_null()
            && unsafe { value.serviceName.to_string() }.ok().as_deref() == Some(SERVICE)
        {
            Ok(())
        } else {
            Err(PlatformError::Io(
                "Managed WFP provider is disabled or has a different service identity".into(),
            ))
        }
    }

    fn verify_container(engine: &Engine) -> PlatformResult<()> {
        unsafe {
            let mut value = ptr::null_mut();
            check(
                FwpmProviderGetByKey0(engine.0, &PROVIDER, &mut value),
                "Read managed WFP provider",
            )?;
            let provider = Allocation(value);
            if provider.0.is_null() {
                return Err(PlatformError::Io("Managed WFP provider is missing".into()));
            }
            validate_provider(&*provider.0)?;
            let mut value = ptr::null_mut();
            check(
                FwpmSubLayerGetByKey0(engine.0, &SUBLAYER, &mut value),
                "Read managed WFP sublayer",
            )?;
            let sublayer = Allocation(value);
            if sublayer.0.is_null() {
                return Err(PlatformError::Io("Managed WFP sublayer is missing".into()));
            }
            let value = &*sublayer.0;
            if value.subLayerKey != SUBLAYER
                || value.providerKey.is_null()
                || *value.providerKey != PROVIDER
                || value.flags & FWPM_SUBLAYER_FLAG_PERSISTENT == 0
                || value.weight != SUBLAYER_WEIGHT
            {
                return Err(PlatformError::Io(
                    "Managed WFP sublayer readback did not match".into(),
                ));
            }
        }
        Ok(())
    }

    fn read_filter(
        engine: &Engine,
        spec: &Spec,
    ) -> PlatformResult<Option<Allocation<FWPM_FILTER0>>> {
        read_versioned_filter(engine, spec, false)
    }

    fn read_versioned_filter(
        engine: &Engine,
        spec: &Spec,
        legacy: bool,
    ) -> PlatformResult<Option<Allocation<FWPM_FILTER0>>> {
        let mut value = ptr::null_mut();
        let code =
            unsafe { FwpmFilterGetByKey0(engine.0, &versioned_key(spec, legacy), &mut value) };
        if code == FWP_E_FILTER_NOT_FOUND.0 as u32 {
            return Ok(None);
        }
        check(code, "Read managed WFP filter")?;
        if value.is_null() {
            return Err(PlatformError::Io("WFP returned an empty filter".into()));
        }
        Ok(Some(Allocation(value)))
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
                FWP_BYTE_BLOB_TYPE => {
                    if a.byteBlob.is_null() || b.byteBlob.is_null() {
                        return false;
                    }
                    let a = &*a.byteBlob;
                    let b = &*b.byteBlob;
                    a.size > 0
                        && a.size <= 65536
                        && a.size == b.size
                        && !a.data.is_null()
                        && !b.data.is_null()
                        && std::slice::from_raw_parts(a.data, a.size as usize)
                            == std::slice::from_raw_parts(b.data, b.size as usize)
                }
                FWP_UINT8 => a.uint8 == b.uint8,
                FWP_UINT16 => a.uint16 == b.uint16,
                FWP_UINT32 => a.uint32 == b.uint32,
                _ => false,
            }
        }
    }

    fn validate_filter(filter: &FWPM_FILTER0, spec: &Spec) -> PlatformResult<()> {
        validate_versioned_filter(filter, spec, false)
    }

    fn validate_versioned_filter(
        filter: &FWPM_FILTER0,
        spec: &Spec,
        legacy: bool,
    ) -> PlatformResult<()> {
        let app = app_id(spec)?;
        let expected = conditions(spec, app.0);
        let provider = if legacy { LEGACY_PROVIDER } else { PROVIDER };
        let sublayer = if legacy { LEGACY_SUBLAYER } else { SUBLAYER };
        let valid = filter.filterKey == versioned_key(spec, legacy)
            && filter.layerKey == layer(spec)
            && filter.subLayerKey == sublayer
            && !filter.providerKey.is_null()
            && unsafe { *filter.providerKey == provider }
            && filter.action.r#type == FWP_ACTION_BLOCK
            && filter.flags.0 & FWPM_FILTER_FLAG_PERSISTENT.0 != 0
            && (legacy || filter.flags.0 & FWPM_FILTER_FLAG_DISABLED.0 == 0)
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
        Err(PlatformError::Io(
            "Managed WFP filter readback did not match the requested scope".into(),
        ))
    }

    fn ensure_filter(engine: &Engine, spec: &Spec) -> PlatformResult<()> {
        if let Some(existing) = read_filter(engine, spec)? {
            return validate_filter(unsafe { &*existing.0 }, spec);
        }
        let app = app_id(spec)?;
        let mut conditions = conditions(spec, app.0);
        let mut provider = PROVIDER;
        let mut name: Vec<u16> = "BettBox AI application protection\0"
            .encode_utf16()
            .collect();
        let filter = FWPM_FILTER0 {
            filterKey: key(spec),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                ..Default::default()
            },
            flags: FWPM_FILTER_FLAG_PERSISTENT,
            providerKey: &mut provider,
            layerKey: layer(spec),
            subLayerKey: SUBLAYER,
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
                "Install managed WFP filter",
            )?;
        }
        Ok(())
    }

    pub(super) fn synchronize(specs: &[Spec], held: bool) -> PlatformResult<()> {
        let engine = Engine::open()?;
        let transaction = Transaction::begin(&engine)?;
        ensure_container(&engine)?;
        for spec in specs {
            ensure_filter(&engine, spec)?;
        }
        // Base-policy verification happens before deleting any full-hold filter.
        for spec in specs {
            let filter = read_filter(&engine, spec)?
                .ok_or_else(|| PlatformError::Io("Managed WFP policy is incomplete".into()))?;
            validate_filter(unsafe { &*filter.0 }, spec)?;
        }
        if !held {
            for spec in specs.iter().filter(|s| s.kind == Kind::NonLoopbackV4) {
                let hold = Spec {
                    kind: Kind::HoldV4,
                    ..spec.clone()
                };
                // A legacy hold can only be removed inside this transaction
                // after the enabled v2 base policy has passed readback. Base
                // filters and provider containers are retained unchanged.
                for legacy in [false, true] {
                    if let Some(filter) = read_versioned_filter(&engine, &hold, legacy)? {
                        validate_versioned_filter(unsafe { &*filter.0 }, &hold, legacy)?;
                        unsafe {
                            check(
                                FwpmFilterDeleteByKey0(engine.0, &versioned_key(&hold, legacy)),
                                "Release exact managed application hold",
                            )?;
                        }
                    }
                }
            }
        }
        transaction.commit()?;
        verify(specs, held)
    }

    pub(super) fn verify(specs: &[Spec], held: bool) -> PlatformResult<()> {
        let engine = Engine::open()?;
        verify_container(&engine)?;
        for spec in specs {
            let filter = read_filter(&engine, spec)?
                .ok_or_else(|| PlatformError::Io("Managed WFP policy is incomplete".into()))?;
            validate_filter(unsafe { &*filter.0 }, spec)?;
        }
        if !held {
            for spec in specs.iter().filter(|s| s.kind == Kind::NonLoopbackV4) {
                let hold = Spec {
                    kind: Kind::HoldV4,
                    ..spec.clone()
                };
                for legacy in [false, true] {
                    if read_versioned_filter(&engine, &hold, legacy)?.is_some() {
                        return Err(PlatformError::Io(
                            "Managed application is still held".into(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn disabled_or_reweighted_filters_cannot_confirm_protection() {
            let file = tempfile::Builder::new().suffix(".exe").tempfile().unwrap();
            let spec = Spec {
                program: file.path().to_path_buf(),
                kind: Kind::HoldV4,
                port: MANAGED_PROXY_PORT,
            };
            let app = app_id(&spec).unwrap();
            let mut conditions = conditions(&spec, app.0);
            let mut provider = PROVIDER;
            let mut filter = FWPM_FILTER0 {
                filterKey: key(&spec),
                providerKey: &mut provider,
                layerKey: layer(&spec),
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
            };
            assert!(validate_filter(&filter, &spec).is_ok());
            filter.flags |= FWPM_FILTER_FLAG_DISABLED;
            assert!(validate_filter(&filter, &spec).is_err());
            filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
            filter.weight.Anonymous.uint8 = 0;
            assert!(validate_filter(&filter, &spec).is_err());
        }

        #[test]
        fn provider_must_be_enabled_and_bound_to_the_product_service() {
            let mut name: Vec<u16> = SERVICE.encode_utf16().chain(Some(0)).collect();
            let mut wrong: Vec<u16> = "AnotherService\0".encode_utf16().collect();
            let mut value = FWPM_PROVIDER0 {
                providerKey: PROVIDER,
                flags: FWPM_PROVIDER_FLAG_PERSISTENT,
                serviceName: PWSTR(name.as_mut_ptr()),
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
            value.serviceName = PWSTR(wrong.as_mut_ptr());
            assert!(validate_provider(&value).is_err());
            value.serviceName = PWSTR(name.as_mut_ptr());
            value.providerKey = LEGACY_PROVIDER;
            assert!(validate_provider(&value).is_err());
        }

        #[test]
        fn legacy_hold_validation_cannot_be_used_to_confirm_current_protection() {
            let file = tempfile::Builder::new().suffix(".exe").tempfile().unwrap();
            let spec = Spec {
                program: file.path().to_path_buf(),
                kind: Kind::HoldV4,
                port: MANAGED_PROXY_PORT,
            };
            let app = app_id(&spec).unwrap();
            let mut conditions = conditions(&spec, app.0);
            let mut provider = LEGACY_PROVIDER;
            let mut filter = FWPM_FILTER0 {
                filterKey: versioned_key(&spec, true),
                providerKey: &mut provider,
                layerKey: layer(&spec),
                subLayerKey: LEGACY_SUBLAYER,
                flags: FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_DISABLED,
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
            assert!(validate_versioned_filter(&filter, &spec, true).is_ok());
            assert!(validate_filter(&filter, &spec).is_err());
            filter.action.r#type = FWP_ACTION_PERMIT;
            assert!(validate_versioned_filter(&filter, &spec, true).is_err());
            filter.action.r#type = FWP_ACTION_BLOCK;
            filter.numFilterConditions = 0;
            assert!(validate_versioned_filter(&filter, &spec, true).is_err());
            filter.numFilterConditions = conditions.len() as u32;
            let different = Spec {
                program: PathBuf::from(r"C:\Windows\System32\cmd.exe"),
                ..spec.clone()
            };
            assert!(validate_versioned_filter(&filter, &different, true).is_err());
            let different = Spec {
                kind: Kind::NonLoopbackV4,
                ..spec.clone()
            };
            assert!(validate_versioned_filter(&filter, &different, true).is_err());
        }

        #[test]
        fn migration_keys_are_distinct_stable_and_bound_to_each_kind() {
            let paths = [PathBuf::from(r"C:\Lab\Protected.exe")];
            let specs = specs(&paths, true).unwrap();
            let mut keys = std::collections::BTreeSet::new();
            for spec in specs {
                assert_ne!(key(&spec), versioned_key(&spec, true));
                assert!(keys.insert(key(&spec).to_u128()));
                assert!(keys.insert(versioned_key(&spec, true).to_u128()));
                let equivalent = Spec {
                    program: PathBuf::from(r"c:\lab\protected.EXE"),
                    ..spec.clone()
                };
                assert_eq!(key(&spec), key(&equivalent));
                assert_eq!(versioned_key(&spec, true), versioned_key(&equivalent, true));
            }
            assert_eq!(keys.len(), 10);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_policy_covers_loopback_and_active_policy_keeps_exact_proxy_only() {
        let paths = [PathBuf::from(r"C:\Lab\Protected.exe")];
        let held = specs(&paths, true).unwrap();
        assert_eq!(held.len(), 5);
        assert!(held.iter().any(|s| s.kind == Kind::HoldV4));
        let active = specs(&paths, false).unwrap();
        assert_eq!(
            active.iter().map(|s| s.kind).collect::<Vec<_>>(),
            vec![
                Kind::NonLoopbackV4,
                Kind::OtherPortV4,
                Kind::NonTcpV4,
                Kind::AllV6
            ]
        );
        assert!(active.iter().all(|s| s.port == 17890));
    }

    #[test]
    fn invalid_scope_never_becomes_a_wildcard_filter() {
        for paths in [
            vec![],
            vec![PathBuf::from("relative.exe")],
            vec![PathBuf::from(r"C:\Lab\folder")],
        ] {
            assert!(specs(&paths, true).is_err());
        }
    }
}
