//! Identity checks and bind protection for the service-owned proxy listener.

use std::{
    net::{IpAddr, Ipv4Addr},
    path::Path,
};

use crate::traits::{PlatformError, PlatformResult};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Listener {
    protocol: Protocol,
    address: IpAddr,
    pid: u32,
}

fn verify_listener_scope(listeners: &[Listener], pid: u32) -> PlatformResult<()> {
    if pid != 0
        && listeners.len() == 2
        && listeners
            .iter()
            .all(|row| row.pid == pid && row.address == IpAddr::V4(Ipv4Addr::LOCALHOST))
        && [Protocol::Tcp, Protocol::Udp].into_iter().all(|protocol| {
            listeners
                .iter()
                .filter(|row| row.protocol == protocol)
                .count()
                == 1
        })
    {
        Ok(())
    } else {
        Err(PlatformError::Io(
            "Managed proxy listener ownership or address did not match".into(),
        ))
    }
}

/// Prevents other executable identities from binding the dedicated port. The
/// caller first secures the runtime directory and holds application traffic.
/// Filters persist across process exit and are never removed by a destructor.
pub fn reserve(core: &Path) -> PlatformResult<()> {
    validate_core_path(core)?;
    native::reserve(core)
}

pub fn verify_reservation(core: &Path) -> PlatformResult<()> {
    validate_core_path(core)?;
    native::verify_reservation(core)
}

/// The caller retains the live child process handle while checking its PID.
pub fn verify_owner(pid: u32) -> PlatformResult<()> {
    if pid == 0 {
        return Err(PlatformError::InvalidInput(
            "Invalid managed core PID".into(),
        ));
    }
    verify_listener_scope(&native::listeners()?, pid)
}

fn validate_core_path(path: &Path) -> PlatformResult<()> {
    let value = path.to_str().ok_or_else(|| {
        PlatformError::InvalidInput("Invalid managed core identity encoding".into())
    })?;
    let bytes = value.as_bytes();
    if bytes.len() < 8
        || bytes.len() > 32759
        || !bytes[0].is_ascii_alphabetic()
        || &bytes[1..3] != b":\\"
        || value[2..].contains([':', '\0', '\r', '\n', '/'])
        || value[3..].split('\\').any(|part| {
            part.is_empty() || part == "." || part == ".." || part.ends_with(['.', ' '])
        })
        || !value
            .rsplit('\\')
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("BettBoxAIGuardedCore.exe"))
    {
        return Err(PlatformError::InvalidInput(
            "Invalid managed core identity path".into(),
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
mod native {
    use super::*;

    pub(super) fn reserve(_: &Path) -> PlatformResult<()> {
        Err(PlatformError::unsupported(
            "managed_listener",
            "Windows Filtering Platform is required",
        ))
    }

    pub(super) fn verify_reservation(core: &Path) -> PlatformResult<()> {
        reserve(core)
    }

    pub(super) fn listeners() -> PlatformResult<Vec<Listener>> {
        Err(PlatformError::unsupported(
            "managed_listener",
            "Windows socket ownership tables are required",
        ))
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use crate::managed_egress_win::MANAGED_PROXY_PORT;
    use std::{ffi::c_void, os::windows::ffi::OsStrExt, ptr};
    use windows::{
        core::{GUID, PCWSTR, PWSTR},
        Win32::{
            Foundation::{BOOL, ERROR_INSUFFICIENT_BUFFER, FWP_E_ALREADY_EXISTS, HANDLE, NO_ERROR},
            NetworkManagement::{IpHelper::*, WindowsFilteringPlatform::*},
            Networking::WinSock::{AF_INET, AF_INET6},
            Security::PSECURITY_DESCRIPTOR,
            System::Rpc::RPC_C_AUTHN_WINNT,
        },
    };

    const PROVIDER: GUID = GUID::from_u128(0x2dc48a5a_67e8_4ef7_80b9_26daeff7160c);
    const SUBLAYER: GUID = GUID::from_u128(0x77491da4_4e7b_49ce_928a_6956c1032b70);
    const FILTER_V4: GUID = GUID::from_u128(0xb9f3db99_d21b_4315_84f2_d156a53d9800);
    const FILTER_V6: GUID = GUID::from_u128(0x77a50f04_569b_43a5_8fb0_31c338271cc6);
    const SERVICE: &str = "BettBoxAIGuardService";
    const SUBLAYER_WEIGHT: u16 = 0x6fa1;

    fn check(code: u32, operation: &str) -> PlatformResult<()> {
        if code == 0 {
            Ok(())
        } else {
            Err(PlatformError::Com {
                code: code as i32,
                context: operation.into(),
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
                    "Open managed listener policy",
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
        fn begin(engine: &'a Engine) -> PlatformResult<Self> {
            unsafe {
                check(
                    FwpmTransactionBegin0(engine.0, 0),
                    "Begin managed listener transaction",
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
                    "Commit managed listener transaction",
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

    fn app_id(path: &Path) -> PlatformResult<Allocation<FWP_BYTE_BLOB>> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut value = ptr::null_mut();
        unsafe {
            check(
                FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut value),
                "Resolve trusted listener executable",
            )?;
        }
        if value.is_null() {
            return Err(PlatformError::Io(
                "Empty trusted listener application identity".into(),
            ));
        }
        Ok(Allocation(value))
    }

    fn validate_container(engine: &Engine) -> PlatformResult<()> {
        unsafe {
            let mut provider = ptr::null_mut();
            check(
                FwpmProviderGetByKey0(engine.0, &PROVIDER, &mut provider),
                "Read managed listener provider",
            )?;
            let provider = Allocation(provider);
            if provider.0.is_null() {
                return Err(PlatformError::Io(
                    "Missing managed listener provider".into(),
                ));
            }
            let value = &*provider.0;
            if value.providerKey != PROVIDER
                || value.flags & FWPM_PROVIDER_FLAG_PERSISTENT == 0
                || value.flags & FWPM_PROVIDER_FLAG_DISABLED != 0
                || value.serviceName.is_null()
                || value.serviceName.to_string().ok().as_deref() != Some(SERVICE)
            {
                return Err(PlatformError::Io(
                    "Managed listener provider readback did not match".into(),
                ));
            }
            let mut sublayer = ptr::null_mut();
            check(
                FwpmSubLayerGetByKey0(engine.0, &SUBLAYER, &mut sublayer),
                "Read managed listener sublayer",
            )?;
            let sublayer = Allocation(sublayer);
            if sublayer.0.is_null() {
                return Err(PlatformError::Io(
                    "Missing managed listener sublayer".into(),
                ));
            }
            let value = &*sublayer.0;
            if value.subLayerKey != SUBLAYER
                || value.providerKey.is_null()
                || *value.providerKey != PROVIDER
                || value.flags & FWPM_SUBLAYER_FLAG_PERSISTENT == 0
                || value.weight != SUBLAYER_WEIGHT
            {
                return Err(PlatformError::Io(
                    "Managed listener sublayer readback did not match".into(),
                ));
            }
        }
        Ok(())
    }

    fn ensure_container(engine: &Engine) -> PlatformResult<()> {
        let mut name: Vec<u16> = "BettBox AI trusted proxy listener\0"
            .encode_utf16()
            .collect();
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
                check(code, "Create managed listener provider")?;
            }
            let value = FWPM_SUBLAYER0 {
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
            let code = FwpmSubLayerAdd0(engine.0, &value, PSECURITY_DESCRIPTOR::default());
            if code != FWP_E_ALREADY_EXISTS.0 as u32 {
                check(code, "Create managed listener sublayer")?;
            }
        }
        validate_container(engine)
    }

    fn conditions(app: *mut FWP_BYTE_BLOB) -> [FWPM_FILTER_CONDITION0; 2] {
        [
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_NOT_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint16: MANAGED_PROXY_PORT,
                    },
                },
            },
        ]
    }

    fn same_condition(actual: &FWPM_FILTER_CONDITION0, expected: &FWPM_FILTER_CONDITION0) -> bool {
        if actual.fieldKey != expected.fieldKey
            || actual.matchType != expected.matchType
            || actual.conditionValue.r#type != expected.conditionValue.r#type
        {
            return false;
        }
        unsafe {
            match expected.conditionValue.r#type {
                FWP_UINT16 => {
                    actual.conditionValue.Anonymous.uint16
                        == expected.conditionValue.Anonymous.uint16
                }
                FWP_BYTE_BLOB_TYPE => {
                    let a = actual.conditionValue.Anonymous.byteBlob;
                    let b = expected.conditionValue.Anonymous.byteBlob;
                    if a.is_null() || b.is_null() {
                        return false;
                    }
                    let (a, b) = (&*a, &*b);
                    a.size > 0
                        && a.size <= 65536
                        && a.size == b.size
                        && !a.data.is_null()
                        && !b.data.is_null()
                        && std::slice::from_raw_parts(a.data, a.size as usize)
                            == std::slice::from_raw_parts(b.data, b.size as usize)
                }
                _ => false,
            }
        }
    }

    fn validate_filter(
        value: &FWPM_FILTER0,
        key: GUID,
        layer: GUID,
        app: *mut FWP_BYTE_BLOB,
    ) -> PlatformResult<()> {
        let expected = conditions(app);
        if value.filterKey == key
            && value.layerKey == layer
            && value.subLayerKey == SUBLAYER
            && !value.providerKey.is_null()
            && unsafe { *value.providerKey == PROVIDER }
            && value.action.r#type == FWP_ACTION_BLOCK
            && value.flags.0 & FWPM_FILTER_FLAG_PERSISTENT.0 != 0
            && value.flags.0 & FWPM_FILTER_FLAG_DISABLED.0 == 0
            && value.weight.r#type == FWP_UINT8
            && unsafe { value.weight.Anonymous.uint8 == 15 }
            && value.numFilterConditions as usize == expected.len()
            && !value.filterCondition.is_null()
        {
            let actual =
                unsafe { std::slice::from_raw_parts(value.filterCondition, expected.len()) };
            if expected
                .iter()
                .all(|e| actual.iter().filter(|a| same_condition(a, e)).count() == 1)
            {
                return Ok(());
            }
        }
        Err(PlatformError::Io(
            "Managed listener bind filter readback did not match".into(),
        ))
    }

    fn read_filter(
        engine: &Engine,
        key: GUID,
        layer: GUID,
        app: *mut FWP_BYTE_BLOB,
    ) -> PlatformResult<()> {
        let mut value = ptr::null_mut();
        unsafe {
            check(
                FwpmFilterGetByKey0(engine.0, &key, &mut value),
                "Read managed listener bind filter",
            )?;
        }
        let value = Allocation(value);
        if value.0.is_null() {
            return Err(PlatformError::Io(
                "Missing managed listener bind filter".into(),
            ));
        }
        validate_filter(unsafe { &*value.0 }, key, layer, app)
    }

    fn layers() -> [(GUID, GUID); 2] {
        [
            (FILTER_V4, FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4),
            (FILTER_V6, FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6),
        ]
    }

    pub(super) fn reserve(core: &Path) -> PlatformResult<()> {
        let engine = Engine::open()?;
        let transaction = Transaction::begin(&engine)?;
        ensure_container(&engine)?;
        let app = app_id(core)?;
        for (key, layer) in layers() {
            let mut conditions = conditions(app.0);
            let mut provider = PROVIDER;
            let mut name: Vec<u16> = "BettBox AI reserved proxy port\0".encode_utf16().collect();
            let filter = FWPM_FILTER0 {
                filterKey: key,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name.as_mut_ptr()),
                    ..Default::default()
                },
                flags: FWPM_FILTER_FLAG_PERSISTENT,
                providerKey: &mut provider,
                layerKey: layer,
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
            let code =
                unsafe { FwpmFilterAdd0(engine.0, &filter, PSECURITY_DESCRIPTOR::default(), None) };
            if code != FWP_E_ALREADY_EXISTS.0 as u32 {
                check(code, "Reserve managed proxy bind port")?;
            }
            read_filter(&engine, key, layer, app.0)?;
        }
        transaction.commit()?;
        verify_reservation(core)
    }

    pub(super) fn verify_reservation(core: &Path) -> PlatformResult<()> {
        let engine = Engine::open()?;
        validate_container(&engine)?;
        let app = app_id(core)?;
        for (key, layer) in layers() {
            read_filter(&engine, key, layer, app.0)?;
        }
        Ok(())
    }

    fn table(protocol: Protocol, family: u32) -> PlatformResult<(Vec<u64>, usize)> {
        let query = |buffer: Option<*mut c_void>, size: &mut u32| unsafe {
            match protocol {
                Protocol::Tcp => GetExtendedTcpTable(
                    buffer,
                    size,
                    BOOL(0),
                    family,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                ),
                Protocol::Udp => {
                    GetExtendedUdpTable(buffer, size, BOOL(0), family, UDP_TABLE_OWNER_PID, 0)
                }
            }
        };
        for _ in 0..3 {
            let mut size = 0u32;
            let code = query(None, &mut size);
            if code != ERROR_INSUFFICIENT_BUFFER.0 && code != NO_ERROR.0 {
                check(code, "Size managed listener ownership table")?;
            }
            if !(4..=16 * 1024 * 1024).contains(&size) {
                return Err(PlatformError::Io(
                    "Invalid managed listener table size".into(),
                ));
            }
            let bytes = (size as usize)
                .checked_add(256)
                .ok_or_else(|| PlatformError::Io("Managed listener table overflow".into()))?;
            let mut storage = vec![0u64; bytes.div_ceil(8)];
            let mut length = (storage.len() * 8) as u32;
            let code = query(Some(storage.as_mut_ptr().cast()), &mut length);
            if code == ERROR_INSUFFICIENT_BUFFER.0 {
                continue;
            }
            check(code, "Read managed listener ownership table")?;
            if length < 4 || length as usize > storage.len() * 8 {
                return Err(PlatformError::Io(
                    "Truncated managed listener ownership table".into(),
                ));
            }
            return Ok((storage, length as usize));
        }
        Err(PlatformError::Io(
            "Managed listener table changed repeatedly".into(),
        ))
    }

    fn rows<T: Copy>(storage: &[u64], length: usize, header: usize) -> PlatformResult<Vec<T>> {
        if length < 4 || length > storage.len() * 8 || header < 4 || header > length {
            return Err(PlatformError::Io(
                "Invalid managed listener table header".into(),
            ));
        }
        let count = unsafe { ptr::read_unaligned(storage.as_ptr().cast::<u32>()) } as usize;
        let end = count
            .checked_mul(std::mem::size_of::<T>())
            .and_then(|bytes| header.checked_add(bytes));
        if length > storage.len() * 8 || end.is_none_or(|end| end > length) {
            return Err(PlatformError::Io(
                "Incomplete managed listener table rows".into(),
            ));
        }
        Ok((0..count)
            .map(|index| unsafe {
                ptr::read_unaligned(
                    storage
                        .as_ptr()
                        .cast::<u8>()
                        .add(header + index * std::mem::size_of::<T>())
                        .cast::<T>(),
                )
            })
            .collect())
    }

    fn port(value: u32) -> u16 {
        let bytes = value.to_ne_bytes();
        u16::from_be_bytes([bytes[0], bytes[1]])
    }

    pub(super) fn listeners() -> PlatformResult<Vec<Listener>> {
        let mut result = Vec::new();
        let (storage, length) = table(Protocol::Tcp, AF_INET.0 as u32)?;
        for row in rows::<MIB_TCPROW_OWNER_PID>(
            &storage,
            length,
            std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table),
        )? {
            if port(row.dwLocalPort) == MANAGED_PROXY_PORT {
                if row.dwState != 2 {
                    return Err(PlatformError::Io("Unexpected managed TCP state".into()));
                }
                result.push(Listener {
                    protocol: Protocol::Tcp,
                    address: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
                    pid: row.dwOwningPid,
                });
            }
        }
        let (storage, length) = table(Protocol::Udp, AF_INET.0 as u32)?;
        for row in rows::<MIB_UDPROW_OWNER_PID>(
            &storage,
            length,
            std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table),
        )? {
            if port(row.dwLocalPort) == MANAGED_PROXY_PORT {
                result.push(Listener {
                    protocol: Protocol::Udp,
                    address: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
                    pid: row.dwOwningPid,
                });
            }
        }
        let (storage, length) = table(Protocol::Tcp, AF_INET6.0 as u32)?;
        for row in rows::<MIB_TCP6ROW_OWNER_PID>(
            &storage,
            length,
            std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
        )? {
            if port(row.dwLocalPort) == MANAGED_PROXY_PORT {
                result.push(Listener {
                    protocol: Protocol::Tcp,
                    address: IpAddr::V6(std::net::Ipv6Addr::from(row.ucLocalAddr)),
                    pid: row.dwOwningPid,
                });
            }
        }
        let (storage, length) = table(Protocol::Udp, AF_INET6.0 as u32)?;
        for row in rows::<MIB_UDP6ROW_OWNER_PID>(
            &storage,
            length,
            std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
        )? {
            if port(row.dwLocalPort) == MANAGED_PROXY_PORT {
                result.push(Listener {
                    protocol: Protocol::Udp,
                    address: IpAddr::V6(std::net::Ipv6Addr::from(row.ucLocalAddr)),
                    pid: row.dwOwningPid,
                });
            }
        }
        Ok(result)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(C)]
        struct TestRow {
            first: u32,
            second: u32,
        }

        #[test]
        fn parses_only_complete_reported_ownership_rows() {
            let mut storage = vec![0u64; 2];
            unsafe {
                ptr::write_unaligned(storage.as_mut_ptr().cast::<u32>(), 1);
                ptr::write_unaligned(
                    storage.as_mut_ptr().cast::<u8>().add(4).cast::<TestRow>(),
                    TestRow {
                        first: 7,
                        second: 9,
                    },
                );
            }
            assert_eq!(
                rows::<TestRow>(&storage, 12, 4).unwrap(),
                vec![TestRow {
                    first: 7,
                    second: 9
                }]
            );
            assert!(rows::<TestRow>(&storage, 8, 4).is_err());
            assert!(rows::<TestRow>(&storage, 32, 4).is_err());
            assert!(rows::<TestRow>(&[], 0, 4).is_err());
            assert!(rows::<TestRow>(&storage, 12, 0).is_err());
            assert!(rows::<TestRow>(&storage, 12, 16).is_err());
            unsafe {
                ptr::write_unaligned(storage.as_mut_ptr().cast::<u32>(), u32::MAX);
            }
            assert!(rows::<TestRow>(&storage, 16, 4).is_err());
        }

        #[test]
        fn port_values_use_network_byte_order() {
            assert_eq!(port(u32::from_ne_bytes([0x45, 0xe2, 0, 0])), 17890);
        }

        #[test]
        fn bind_policy_readback_rejects_disabled_or_changed_scope() {
            let mut identity = vec![1u8, 2, 3, 0];
            let mut app = FWP_BYTE_BLOB {
                size: identity.len() as u32,
                data: identity.as_mut_ptr(),
            };
            let mut conditions = conditions(&mut app);
            let mut provider = PROVIDER;
            let mut filter = FWPM_FILTER0 {
                filterKey: FILTER_V4,
                providerKey: &mut provider,
                layerKey: FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
                subLayerKey: SUBLAYER,
                flags: FWPM_FILTER_FLAG_PERSISTENT,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 15 },
                },
                numFilterConditions: 2,
                filterCondition: conditions.as_mut_ptr(),
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    ..Default::default()
                },
                ..Default::default()
            };
            let app_pointer = &mut app as *mut FWP_BYTE_BLOB;
            let valid = |filter: &FWPM_FILTER0| {
                validate_filter(
                    filter,
                    FILTER_V4,
                    FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
                    app_pointer,
                )
                .is_ok()
            };
            assert!(valid(&filter));
            filter.flags |= FWPM_FILTER_FLAG_DISABLED;
            assert!(!valid(&filter));
            filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
            conditions[0].matchType = FWP_MATCH_EQUAL;
            assert!(!valid(&filter));
            conditions[0].matchType = FWP_MATCH_NOT_EQUAL;
            conditions[1].conditionValue.Anonymous.uint16 = 17891;
            assert!(!valid(&filter));
            conditions[1].conditionValue.Anonymous.uint16 = MANAGED_PROXY_PORT;
            assert_eq!(
                unsafe { conditions[1].conditionValue.Anonymous.uint16 },
                MANAGED_PROXY_PORT
            );
            filter.numFilterConditions = 1;
            assert!(!valid(&filter));
            filter.numFilterConditions = 2;
            filter.action.r#type = FWP_ACTION_PERMIT;
            assert!(!valid(&filter));
            filter.action.r#type = FWP_ACTION_BLOCK;
            filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
            assert!(!valid(&filter));
            filter.layerKey = FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4;
            assert!(valid(&filter));
        }

        #[test]
        fn reads_all_native_ownership_tables_without_changing_network_state() {
            listeners().expect("Native ownership tables must be readable");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected() -> Vec<Listener> {
        [Protocol::Tcp, Protocol::Udp]
            .into_iter()
            .map(|protocol| Listener {
                protocol,
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                pid: 1234,
            })
            .collect()
    }

    #[test]
    fn requires_exact_tcp_and_udp_loopback_owners() {
        assert!(verify_listener_scope(&expected(), 1234).is_ok());
        let mut reversed = expected();
        reversed.reverse();
        assert!(verify_listener_scope(&reversed, 1234).is_ok());
    }

    #[test]
    fn rejects_missing_protocol_and_empty_readback() {
        let rows = expected();
        assert!(verify_listener_scope(&[], 1234).is_err());
        assert!(verify_listener_scope(&rows[..1], 1234).is_err());
        assert!(verify_listener_scope(&rows[1..], 1234).is_err());
    }

    #[test]
    fn rejects_foreign_pid_and_invalid_owned_pid() {
        let mut rows = expected();
        rows[0].pid = 9999;
        assert!(verify_listener_scope(&rows, 1234).is_err());
        rows = expected();
        rows[1].pid = 9999;
        assert!(verify_listener_scope(&rows, 1234).is_err());
        assert!(verify_listener_scope(&expected(), 0).is_err());
    }

    #[test]
    fn rejects_wildcard_non_loopback_and_ipv6_listeners() {
        for address in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        ] {
            for index in 0..2 {
                let mut rows = expected();
                rows[index].address = address;
                assert!(verify_listener_scope(&rows, 1234).is_err());
            }
        }
    }

    #[test]
    fn rejects_additional_and_duplicate_listeners() {
        let mut rows = expected();
        rows.push(rows[0]);
        assert!(verify_listener_scope(&rows, 1234).is_err());
        let mut rows = expected();
        rows[1].protocol = Protocol::Tcp;
        assert!(verify_listener_scope(&rows, 1234).is_err());
    }

    #[test]
    fn reservation_requires_an_absolute_unambiguous_owned_core_path() {
        assert!(validate_core_path(Path::new(
            r"C:\ProgramData\BettBoxAI-Guard\managed\runtime\BettBoxAIGuardedCore.exe"
        ))
        .is_ok());
        assert!(validate_core_path(Path::new(r"D:\实验\BettBoxAIGuardedCore.exe")).is_ok());
        for value in [
            r"relative\BettBoxAIGuardedCore.exe",
            r"C:\Lab\Other.exe",
            r"C:\Lab\..\BettBoxAIGuardedCore.exe",
            r"C:\Lab.\BettBoxAIGuardedCore.exe",
            r"C:\Lab\BettBoxAIGuardedCore.exe:stream",
            r"\\server\share\BettBoxAIGuardedCore.exe",
            "C:\\Lab\\BettBoxAIGuardedCore.exe\0",
        ] {
            assert!(validate_core_path(Path::new(value)).is_err(), "{value:?}");
        }
    }
}
