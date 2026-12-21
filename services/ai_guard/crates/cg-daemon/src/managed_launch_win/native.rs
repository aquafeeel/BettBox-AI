//! Native user-session lifetime and filesystem access for a managed launch.

use super::{
    managed_environment, path_within, quote_argument, same_launch_transaction,
    validate_launch_status, ManagedLaunchRequest,
};
use crate::ipc_pipe::PipeClient;
use cg_protocol::{ManagedGuardStatus, PipeRequest, PipeResponse, DEFAULT_PIPE_NAME};
use std::{
    ffi::c_void,
    fs::OpenOptions,
    io::Write,
    mem::{size_of, size_of_val},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
    ptr,
    time::Duration,
};
use windows::{
    core::{PCWSTR, PWSTR},
    Win32::{
        Foundation::{
            CloseHandle, LocalFree, SetHandleInformation, BOOL, HANDLE, HANDLE_FLAGS, HLOCAL,
            WIN32_ERROR,
        },
        Security::{Authorization::*, *},
        System::{JobObjects::*, StationsAndDesktops::*, Threading::*},
    },
};

const READ_EXECUTE: u32 = 0x0012_00a9;
const MODIFY: u32 = 0x0013_01bf;
const METADATA: u32 = 0x0010_0080;

fn new_log_directory() -> Result<PathBuf, String> {
    let logs = PathBuf::from(
        std::env::var_os("LOCALAPPDATA").ok_or("The user application directory is unavailable")?,
    )
    .join("BettBoxAI")
    .join("ManagedLaunches");
    if crate::journal::has_reparse_point_in_chain(&logs) {
        return Err("The launch log directory contains a reparse point".into());
    }
    std::fs::create_dir_all(&logs).map_err(|_| "Cannot create the launch log directory")?;
    if crate::journal::has_reparse_point_in_chain(&logs) {
        return Err("The launch log directory changed during creation".into());
    }
    Ok(tempfile::Builder::new()
        .prefix("launch-")
        .tempdir_in(&logs)
        .map_err(|_| "Cannot create owned application logs")?
        .keep())
}

fn error(action: &str, code: windows::core::Error) -> String {
    format!("{action} failed ({:#010x})", code.code().0)
}
fn checked(code: WIN32_ERROR, action: &str) -> Result<(), String> {
    if code.0 == 0 {
        Ok(())
    } else {
        Err(format!("{action} failed ({})", code.0))
    }
}
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}
fn wide_path(value: &Path) -> Result<Vec<u16>, String> {
    value
        .to_str()
        .map(wide)
        .ok_or_else(|| "A launch path is not valid Unicode".into())
}

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}
struct LocalAllocation(*mut c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(HLOCAL(self.0));
            }
        }
    }
}

#[link(name = "userenv")]
extern "system" {
    fn CreateAppContainerProfile(
        name: PCWSTR,
        display: PCWSTR,
        description: PCWSTR,
        capabilities: *const SID_AND_ATTRIBUTES,
        count: u32,
        sid: *mut PSID,
    ) -> i32;
    fn DeriveAppContainerSidFromAppContainerName(name: PCWSTR, sid: *mut PSID) -> i32;
}
struct Profile(PSID);
impl Profile {
    fn derive() -> Result<Self, String> {
        let name = wide(cg_platform::managed_isolation_win::MANAGED_ISOLATION_PROFILE);
        let mut value = PSID::default();
        let code =
            unsafe { DeriveAppContainerSidFromAppContainerName(PCWSTR(name.as_ptr()), &mut value) };
        if code < 0 {
            return Err(format!("Managed profile derivation failed ({code:#010x})"));
        }
        let result = Self(value);
        if result.0.is_invalid() || !unsafe { IsValidSid(result.0).as_bool() } {
            return Err("Invalid managed package identity".into());
        }
        Ok(result)
    }
    fn open() -> Result<Self, String> {
        let name = wide(cg_platform::managed_isolation_win::MANAGED_ISOLATION_PROFILE);
        let description = wide("BettBox-AI managed residential network protection");
        let mut value = PSID::default();
        let result = unsafe {
            CreateAppContainerProfile(
                PCWSTR(name.as_ptr()),
                PCWSTR(name.as_ptr()),
                PCWSTR(description.as_ptr()),
                ptr::null(),
                0,
                &mut value,
            )
        };
        if result == 0x8007_00b7u32 as i32 {
            let result = unsafe {
                DeriveAppContainerSidFromAppContainerName(PCWSTR(name.as_ptr()), &mut value)
            };
            if result < 0 {
                return Err(format!(
                    "Managed profile derivation failed ({result:#010x})"
                ));
            }
        } else if result < 0 {
            return Err(format!("Managed profile creation failed ({result:#010x})"));
        }
        let profile = Self(value);
        if profile.0.is_invalid() || !unsafe { IsValidSid(profile.0).as_bool() } {
            return Err("Managed profile returned an invalid SID".into());
        }
        let expected = cg_platform::managed_isolation_win::identity()
            .map_err(|_| "Cannot derive managed identity")?;
        if sid_text(profile.0)? != expected.package_sid {
            return Err("Managed profile SID mismatch".into());
        }
        Ok(profile)
    }
}
impl Drop for Profile {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                FreeSid(self.0);
            }
        }
    }
}

fn sid_text(sid: PSID) -> Result<String, String> {
    let mut text = PWSTR::null();
    unsafe { ConvertSidToStringSidW(sid, &mut text) }.map_err(|e| error("Format identity", e))?;
    let _allocation = LocalAllocation(text.0.cast());
    unsafe { text.to_string() }.map_err(|_| "Invalid identity text".into())
}

fn token_information(token: HANDLE, kind: TOKEN_INFORMATION_CLASS) -> Result<Vec<usize>, String> {
    let mut bytes = 0;
    let _ = unsafe { GetTokenInformation(token, kind, None, 0, &mut bytes) };
    if bytes == 0 || bytes > 65_536 {
        return Err("Invalid process identity size".into());
    }
    let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    unsafe {
        GetTokenInformation(
            token,
            kind,
            Some(storage.as_mut_ptr().cast()),
            (storage.len() * size_of::<usize>()) as u32,
            &mut bytes,
        )
    }
    .map_err(|e| error("Read process identity", e))?;
    Ok(storage)
}

fn process_token(process: HANDLE) -> Result<OwnedHandle, String> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }
        .map_err(|e| error("Open process identity", e))?;
    Ok(OwnedHandle(token))
}

fn verify_contained_process(process: HANDLE, expected: PSID) -> Result<(), String> {
    let token = process_token(process)?;
    let contained = token_information(token.0, TokenIsAppContainer)?;
    if unsafe { *contained.as_ptr().cast::<u32>() } != 1 {
        return Err("The suspended process has no AppContainer identity".into());
    }
    let capabilities = token_information(token.0, TokenCapabilities)?;
    if unsafe { *capabilities.as_ptr().cast::<u32>() } != 0 {
        return Err("The suspended process has unexpected capabilities".into());
    }
    let package = token_information(token.0, TokenAppContainerSid)?;
    let actual =
        unsafe { &*package.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>() }.TokenAppContainer;
    if actual.is_invalid()
        || !unsafe { IsValidSid(actual).as_bool() }
        || unsafe { EqualSid(actual, expected) }.is_err()
    {
        return Err("The suspended process has a different package identity".into());
    }
    Ok(())
}

fn real_path(value: &str, directory: bool) -> Result<PathBuf, String> {
    let path = Path::new(value);
    if crate::journal::has_reparse_point_in_chain(path) {
        return Err("Launch paths cannot contain reparse points".into());
    }
    let metadata = std::fs::metadata(path).map_err(|_| "A selected launch path is unavailable")?;
    if (directory && !metadata.is_dir()) || (!directory && !metadata.is_file()) {
        return Err("The selected launch path has the wrong type".into());
    }
    let canonical =
        std::fs::canonicalize(path).map_err(|_| "Cannot resolve a selected launch path")?;
    let text = canonical.to_str().ok_or("Invalid launch path")?;
    let text = text.strip_prefix(r"\\?\").unwrap_or(text);
    if !text.eq_ignore_ascii_case(value) {
        return Err("Select the canonical executable and project paths".into());
    }
    Ok(PathBuf::from(text))
}

fn validate_directories(binary: &Path, workspace: &Path) -> Result<(), String> {
    for path in [binary, workspace] {
        if path.parent().is_none_or(|parent| parent.parent().is_none()) {
            return Err("A drive root cannot be granted to the managed package".into());
        }
        for key in [
            "SystemRoot",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramData",
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
        ] {
            let Some(root) = std::env::var_os(key) else {
                continue;
            };
            let root = root.to_str().ok_or("Invalid system directory identity")?;
            let selected = path.to_str().ok_or("Invalid selected directory")?;
            if path_within(root, selected) {
                return Err("Select a specific application and project directory".into());
            }
            if path == workspace
                && [
                    "SystemRoot",
                    "ProgramFiles",
                    "ProgramFiles(x86)",
                    "ProgramData",
                ]
                .contains(&key)
                && path_within(selected, root)
            {
                return Err(
                    "System and shared application directories cannot be writable projects".into(),
                );
            }
        }
    }
    Ok(())
}

fn read_acl(path: &Path) -> Result<(LocalAllocation, *mut ACL), String> {
    let name = wide_path(path)?;
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let mut acl = ptr::null_mut();
    let code = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut acl),
            None,
            &mut descriptor,
        )
    };
    let allocation = LocalAllocation(descriptor.0);
    checked(code, "Read directory permissions")?;
    if acl.is_null() {
        return Err("An unrestricted directory ACL cannot be used for managed launch".into());
    }
    Ok((allocation, acl))
}

fn grant(path: &Path, sid: PSID, mask: u32, inherit: bool) -> Result<(), String> {
    if crate::journal::has_reparse_point_in_chain(path) {
        return Err("Directory changed during permission preparation".into());
    }
    let (_old_descriptor, old_acl) = read_acl(path)?;
    let trustee = TRUSTEE_W {
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_UNKNOWN,
        ptstrName: PWSTR(sid.0.cast()),
        ..Default::default()
    };
    let mut effective = 0;
    checked(
        unsafe { GetEffectiveRightsFromAclW(old_acl, &trustee, &mut effective) },
        "Read current managed directory permissions",
    )?;
    if effective & mask == mask {
        return Ok(());
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: if inherit {
            CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
        } else {
            ACE_FLAGS(0)
        },
        Trustee: trustee,
    };
    let mut new_acl = ptr::null_mut();
    let code = unsafe { SetEntriesInAclW(Some(&[entry]), Some(old_acl), &mut new_acl) };
    let _new_allocation = LocalAllocation(new_acl.cast());
    checked(code, "Prepare managed directory permissions")?;
    let name = wide_path(path)?;
    checked(
        unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(name.as_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                PSID::default(),
                PSID::default(),
                Some(new_acl),
                None,
            )
        },
        "Set managed directory permissions",
    )?;
    let (_readback, actual) = read_acl(path)?;
    let mut effective = 0;
    checked(
        unsafe { GetEffectiveRightsFromAclW(actual, &trustee, &mut effective) },
        "Read back managed directory permissions",
    )?;
    if effective & mask != mask {
        return Err("Managed directory permission readback mismatch".into());
    }
    Ok(())
}

fn label_workspace(path: &Path) -> Result<(), String> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let label = wide("S:(ML;OICI;NW;;;LW)");
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(label.as_ptr()),
            1,
            &mut descriptor,
            None,
        )
    }
    .map_err(|e| error("Prepare project integrity label", e))?;
    let _allocation = LocalAllocation(descriptor.0);
    let mut present = BOOL::default();
    let mut defaulted = BOOL::default();
    let mut acl = ptr::null_mut();
    unsafe { GetSecurityDescriptorSacl(descriptor, &mut present, &mut acl, &mut defaulted) }
        .map_err(|e| error("Read project integrity label", e))?;
    if !present.as_bool() || acl.is_null() {
        return Err("Project integrity label is missing".into());
    }
    let name = wide_path(path)?;
    checked(
        unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(name.as_ptr()),
                SE_FILE_OBJECT,
                LABEL_SECURITY_INFORMATION,
                PSID::default(),
                PSID::default(),
                None,
                Some(acl),
            )
        },
        "Set project integrity label",
    )?;
    let mut readback_descriptor = PSECURITY_DESCRIPTOR::default();
    let mut readback_acl = ptr::null_mut();
    let code = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            None,
            None,
            None,
            Some(&mut readback_acl),
            &mut readback_descriptor,
        )
    };
    let _readback = LocalAllocation(readback_descriptor.0);
    checked(code, "Read back project integrity label")?;
    if readback_acl.is_null() {
        return Err("Project integrity label readback is missing".into());
    }
    let mut low = false;
    for index in 0..unsafe { (*readback_acl).AceCount } as u32 {
        let mut raw = ptr::null_mut();
        unsafe { GetAce(readback_acl, index, &mut raw) }
            .map_err(|e| error("Read project integrity entry", e))?;
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        if header.AceType != 0x11 {
            continue;
        }
        if (header.AceSize as usize) < size_of::<SYSTEM_MANDATORY_LABEL_ACE>() {
            return Err("Invalid project integrity entry".into());
        }
        let entry = unsafe { &*raw.cast::<SYSTEM_MANDATORY_LABEL_ACE>() };
        let sid = PSID((&entry.SidStart as *const u32).cast_mut().cast());
        if unsafe { IsValidSid(sid).as_bool() }
            && sid_text(sid)? == "S-1-16-4096"
            && entry.Mask & 1 == 1
            && header.AceFlags & 3 == 3
        {
            low = true;
        }
    }
    if !low {
        return Err("Project integrity label readback mismatch".into());
    }
    Ok(())
}

struct OwnedDesktop {
    station: HWINSTA,
    desktop: HDESK,
    name: Vec<u16>,
}

fn owned_desktop_path(station: &str, unique: &str) -> Result<String, String> {
    if station.is_empty()
        || station.len() > 256
        || station.contains(['\\', '/', '\0'])
        || unique.is_empty()
        || unique.len() > 120
        || !unique
            .bytes()
            .all(|value| value.is_ascii_alphanumeric() || matches!(value, b'-' | b'_'))
    {
        return Err("Invalid isolated desktop identity".into());
    }
    Ok(format!("{station}\\BettBoxAI-{unique}"))
}

fn window_station_name(station: HWINSTA) -> Result<String, String> {
    let mut needed = 0;
    let _ = unsafe {
        GetUserObjectInformationW(HANDLE(station.0), UOI_NAME, None, 0, Some(&mut needed))
    };
    if !(4..=65_536).contains(&needed) || needed % 2 != 0 {
        return Err("Invalid system-assigned window station name".into());
    }
    let mut text = vec![0u16; needed as usize / 2];
    unsafe {
        GetUserObjectInformationW(
            HANDLE(station.0),
            UOI_NAME,
            Some(text.as_mut_ptr().cast()),
            needed,
            Some(&mut needed),
        )
    }
    .map_err(|e| error("Read system-assigned window station name", e))?;
    let end = text
        .iter()
        .position(|value| *value == 0)
        .ok_or("Unterminated window station name")?;
    String::from_utf16(&text[..end]).map_err(|_| "Invalid window station text".into())
}

#[cfg(test)]
mod desktop_tests {
    use super::*;

    #[test]
    fn system_assigned_station_name_is_used_without_accepting_a_path() {
        assert_eq!(
            owned_desktop_path("Service-0x0-1234$", "launch-1234").unwrap(),
            r"Service-0x0-1234$\BettBoxAI-launch-1234"
        );
        for station in ["", r"WinSta0\Default", "bad\0name", &"x".repeat(257)] {
            assert!(owned_desktop_path(station, "launch-1234").is_err());
        }
        for unique in [
            "",
            r"bad\Default",
            "bad/name",
            "bad name",
            "bad\0name",
            &"x".repeat(121),
        ] {
            assert!(owned_desktop_path("Service-0x0-1234$", unique).is_err());
        }
    }
}
impl OwnedDesktop {
    fn create(sid: PSID, unique: &str) -> Result<Self, String> {
        let token = process_token(unsafe { GetCurrentProcess() })?;
        let user = token_information(token.0, TokenUser)?;
        let user = sid_text(unsafe { &*user.as_ptr().cast::<TOKEN_USER>() }.User.Sid)?;
        let sddl = wide(&format!(
            "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user})(A;;GA;;;{})S:(ML;;NW;;;LW)",
            sid_text(sid)?
        ));
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                1,
                &mut descriptor,
                None,
            )
        }
        .map_err(|e| error("Prepare application desktop", e))?;
        let _allocation = LocalAllocation(descriptor.0);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: BOOL(0),
        };
        let mut result = Self {
            station: HWINSTA::default(),
            desktop: HDESK::default(),
            name: Vec::new(),
        };
        let original =
            unsafe { GetProcessWindowStation() }.map_err(|e| error("Read launcher desktop", e))?;
        result.station = unsafe {
            CreateWindowStationW(
                // Windows reserves caller-specified window station names for
                // administrators. NULL asks Windows to assign the logon name.
                PCWSTR::null(),
                1, // CWF_CREATE_ONLY rejects an existing station without changing it.
                0x000f_037f,
                Some(&attributes),
            )
        }
        .map_err(|e| error("Create application window station", e))?;
        result.name = wide(&owned_desktop_path(
            &window_station_name(result.station)?,
            unique,
        )?);
        let desktop_name = wide(&format!("BettBoxAI-{unique}"));
        unsafe { SetProcessWindowStation(result.station) }
            .map_err(|e| error("Select application window station", e))?;
        let desktop = unsafe {
            CreateDesktopW(
                PCWSTR(desktop_name.as_ptr()),
                PCWSTR::null(),
                None,
                DESKTOP_CONTROL_FLAGS(0),
                0x000f_01ff,
                Some(&attributes),
            )
        };
        let restored = unsafe { SetProcessWindowStation(original) };
        result.desktop = desktop.map_err(|e| error("Create application desktop", e))?;
        restored.map_err(|e| error("Restore launcher window station", e))?;
        Ok(result)
    }
}
impl Drop for OwnedDesktop {
    fn drop(&mut self) {
        unsafe {
            if !self.desktop.is_invalid() {
                let _ = CloseDesktop(self.desktop);
            }
            if !self.station.is_invalid() {
                let _ = CloseWindowStation(self.station);
            }
        }
    }
}

struct AttributeList {
    storage: Vec<usize>,
    value: LPPROC_THREAD_ATTRIBUTE_LIST,
    initialized: bool,
}
impl AttributeList {
    fn create() -> Result<Self, String> {
        let mut bytes = 0;
        let _ = unsafe {
            InitializeProcThreadAttributeList(
                LPPROC_THREAD_ATTRIBUTE_LIST::default(),
                2,
                0,
                &mut bytes,
            )
        };
        if bytes == 0 || bytes > 65_536 {
            return Err("Invalid startup attribute size".into());
        }
        let mut result = Self {
            storage: vec![0; bytes.div_ceil(size_of::<usize>())],
            value: LPPROC_THREAD_ATTRIBUTE_LIST::default(),
            initialized: false,
        };
        result.value = LPPROC_THREAD_ATTRIBUTE_LIST(result.storage.as_mut_ptr().cast());
        unsafe { InitializeProcThreadAttributeList(result.value, 2, 0, &mut bytes) }
            .map_err(|e| error("Prepare contained process attributes", e))?;
        result.initialized = true;
        Ok(result)
    }
    fn set<T>(&self, key: u32, data: &[T]) -> Result<(), String> {
        unsafe {
            UpdateProcThreadAttribute(
                self.value,
                0,
                key as usize,
                Some(data.as_ptr().cast()),
                size_of_val(data),
                None,
                None,
            )
        }
        .map_err(|e| error("Set contained process attributes", e))
    }
}
impl Drop for AttributeList {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                DeleteProcThreadAttributeList(self.value);
            }
        }
    }
}

struct ContainedProcess {
    process: OwnedHandle,
    thread: OwnedHandle,
    job: OwnedHandle,
    assigned: bool,
}
impl Drop for ContainedProcess {
    fn drop(&mut self) {
        unsafe {
            if self.assigned {
                let _ = TerminateJobObject(self.job.0, 2);
            } else if !self.process.0.is_invalid() {
                let _ = TerminateProcess(self.process.0, 2);
            }
        }
    }
}

fn prepared_status(program: &str) -> Result<ManagedGuardStatus, String> {
    let mut pipe = PipeClient::connect_managed(DEFAULT_PIPE_NAME, 3000)
        .map_err(|_| "The installed protection service identity was not verified")?;
    let response = pipe
        .call(&PipeRequest::PrepareManagedLaunch {
            program_path: program.into(),
        })
        .map_err(|_| "The protection service did not confirm startup")?;
    let PipeResponse::ManagedStatus { state } = response else {
        return Err("The protection service rejected startup".into());
    };
    validate_launch_status(&state, program, crate::protocol::now_unix_secs())?;
    Ok(state)
}

/// Called only after the service matched this path to its enrolled transaction
/// and verified the package network policy. This never grants write access.
pub(super) fn prepare_program_access(program: &str) -> Result<(), String> {
    let executable = real_path(program, false)?;
    let binary = executable
        .parent()
        .ok_or("Executable directory is unavailable")?;
    if binary
        .parent()
        .is_none_or(|parent| parent.parent().is_none())
    {
        return Err("A drive root cannot be a managed application directory".into());
    }
    let profile = Profile::derive()?;
    for ancestor in binary.ancestors().skip(1) {
        grant(ancestor, profile.0, METADATA, false)?;
    }
    grant(binary, profile.0, READ_EXECUTE, true)
}

pub(super) fn run(request: ManagedLaunchRequest) -> Result<serde_json::Value, String> {
    if cfg!(feature = "lab-acceptance")
        && std::env::var("COMPUTERNAME").as_deref() != Ok("AI-GUARD-PRO")
    {
        return Err("The lab launcher is restricted to its disposable guest".into());
    }
    if cg_platform::access_win::is_elevated().map_err(|_| "Cannot verify launcher privileges")? {
        return Err(
            "Start protected applications from a standard-permission BettBox-AI session".into(),
        );
    }
    let executable = real_path(&request.program, false)?;
    let workspace = real_path(&request.working_directory, true)?;
    let binary_directory = executable
        .parent()
        .ok_or("The executable directory is unavailable")?;
    validate_directories(binary_directory, &workspace)?;
    let _executable_lock = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&executable)
        .map_err(|_| "The selected executable cannot be locked for startup")?;
    let before = prepared_status(&request.program)?;
    let profile = Profile::open()?;
    let run_directory = new_log_directory()?;
    let permission_receipt = serde_json::json!({
        "schema":1,"status":"preparing","package_sid":sid_text(profile.0)?,
        "binary_directory_read":binary_directory,"workspace_modify":workspace,
        "workspace_low_integrity":true,"grants_persist_after_exit":true,
        "uninstall_cleanup_verified":false,"production_ready":false
    });
    std::fs::write(
        run_directory.join("directory-access.json"),
        serde_json::to_vec_pretty(&permission_receipt)
            .map_err(|_| "Cannot encode directory access receipt")?,
    )
    .map_err(|_| "Cannot record the explicit directory access before launch")?;
    // The selected package shares these explicit grants across managed apps.
    // Only metadata access is added to ancestor directories.
    for selected in [binary_directory, workspace.as_path()] {
        for ancestor in selected.ancestors().skip(1) {
            grant(ancestor, profile.0, METADATA, false)?;
        }
    }
    grant(binary_directory, profile.0, READ_EXECUTE, true)?;
    grant(&workspace, profile.0, MODIFY, true)?;
    label_workspace(&workspace)?;
    let unique = run_directory
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("Invalid launch identity")?;
    let mut streams = Vec::new();
    for name in ["stdin.log", "stdout.log", "stderr.log"] {
        streams.push(
            OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(run_directory.join(name))
                .map_err(|_| "Cannot create owned application standard streams")?,
        );
    }
    let handles: Vec<HANDLE> = streams
        .iter()
        .map(|file| HANDLE(file.as_raw_handle()))
        .collect();
    for handle in &handles {
        unsafe { SetHandleInformation(*handle, 1, HANDLE_FLAGS(1)) }
            .map_err(|e| error("Prepare inherited standard stream", e))?;
    }
    let desktop = OwnedDesktop::create(profile.0, unique)?;
    let attributes = AttributeList::create()?;
    let capabilities = [SECURITY_CAPABILITIES {
        AppContainerSid: profile.0,
        ..Default::default()
    }];
    attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    let inherited_environment = std::env::vars_os()
        .map(|(key, value)| {
            Ok((
                key.into_string()
                    .map_err(|_| "The process environment is not Unicode")?,
                value
                    .into_string()
                    .map_err(|_| "The process environment is not Unicode")?,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut environment = managed_environment(inherited_environment)?;
    let application = wide_path(&executable)?;
    let directory = wide_path(&workspace)?;
    let mut command = wide(
        &std::iter::once(&request.program)
            .chain(request.arguments.iter())
            .map(|value| quote_argument(value))
            .collect::<Vec<_>>()
            .join(" "),
    );
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.lpDesktop = PWSTR(desktop.name.as_ptr().cast_mut());
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    startup.lpAttributeList = attributes.value;
    let job = OwnedHandle(
        unsafe { CreateJobObjectW(None, PCWSTR::null()) }
            .map_err(|e| error("Create application job", e))?,
    );
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        )
    }
    .map_err(|e| error("Constrain application lifetime", e))?;
    let mut information = PROCESS_INFORMATION::default();
    unsafe {
        CreateProcessW(
            PCWSTR(application.as_ptr()),
            PWSTR(command.as_mut_ptr()),
            None,
            None,
            true,
            CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT,
            Some(environment.as_mut_ptr().cast()),
            PCWSTR(directory.as_ptr()),
            &startup.StartupInfo,
            &mut information,
        )
    }
    .map_err(|e| error("Create suspended contained application", e))?;
    let mut child = ContainedProcess {
        process: OwnedHandle(information.hProcess),
        thread: OwnedHandle(information.hThread),
        job,
        assigned: false,
    };
    unsafe { AssignProcessToJobObject(child.job.0, child.process.0) }
        .map_err(|e| error("Assign application job", e))?;
    child.assigned = true;
    verify_contained_process(child.process.0, profile.0)?;
    let after = prepared_status(&request.program)?;
    same_launch_transaction(&before, &after)?;
    if unsafe { ResumeThread(child.thread.0) } == u32::MAX {
        return Err("The contained application could not be resumed".into());
    }
    println!(
        "{}",
        serde_json::json!({"ok":true,"status":"started","process_id":information.dwProcessId,
        "appcontainer_sid":sid_text(profile.0)?,"generation":after.generation,"service_boot_id":after.service_boot_id,
        "logs_directory":run_directory,"shared_binary_directory_read":binary_directory,"shared_workspace_write":workspace,
        "production_ready":false})
    );
    std::io::stdout()
        .flush()
        .map_err(|_| "The application startup receipt could not be delivered")?;
    loop {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        unsafe {
            QueryInformationJobObject(
                child.job.0,
                JobObjectBasicAccountingInformation,
                (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of_val(&accounting) as u32,
                None,
            )
        }
        .map_err(|e| error("Read application lifetime", e))?;
        if accounting.ActiveProcesses == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut exit = 0;
    unsafe { GetExitCodeProcess(child.process.0, &mut exit) }
        .map_err(|e| error("Read application completion", e))?;
    Ok(
        serde_json::json!({"ok":exit==0,"status":"exited","exit_code":exit,"logs_directory":run_directory,"production_ready":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_temporary_directory_acl_and_low_label_are_read_back() {
        // Only this newly allocated temporary directory is changed.
        // No profile, service, process or network policy is created.
        let directory = tempfile::tempdir().unwrap();
        let identity = Profile::derive().unwrap();
        grant(directory.path(), identity.0, MODIFY, true).unwrap();
        grant(directory.path(), identity.0, MODIFY, true).unwrap();
        label_workspace(directory.path()).unwrap();
        let (_descriptor, acl) = read_acl(directory.path()).unwrap();
        let trustee = TRUSTEE_W {
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: PWSTR(identity.0 .0.cast()),
            ..Default::default()
        };
        let mut actual = 0;
        checked(
            unsafe { GetEffectiveRightsFromAclW(acl, &trustee, &mut actual) },
            "Read test permissions",
        )
        .unwrap();
        assert_eq!(actual & MODIFY, MODIFY);
    }

    #[test]
    fn a_normal_current_process_is_rejected_as_a_contained_child() {
        let profile = Profile::derive().unwrap();
        assert!(verify_contained_process(unsafe { GetCurrentProcess() }, profile.0).is_err());
    }

    #[test]
    fn native_paths_require_an_existing_exact_file_or_directory() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("agent.exe");
        std::fs::write(&file, b"owned test fixture").unwrap();
        let resolved = std::fs::canonicalize(&file).unwrap();
        let resolved = resolved
            .to_str()
            .unwrap()
            .strip_prefix(r"\\?\")
            .unwrap()
            .to_string();
        assert!(real_path(&resolved, false).is_ok());
        assert!(real_path(&resolved, true).is_err());
        assert!(real_path(&format!("{resolved}.missing"), false).is_err());
    }
}
