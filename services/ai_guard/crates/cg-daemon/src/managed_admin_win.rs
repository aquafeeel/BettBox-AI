//! One private, authenticated channel for a single UAC-approved operation.

use crate::ipc_pipe::PipeClient;
use cg_protocol::{PipeRequest, PipeResponse, DEFAULT_PIPE_NAME};
use std::{
    ffi::c_void,
    path::{Path, PathBuf},
};
use windows::{
    core::{GUID, PCWSTR, PWSTR},
    Win32::{
        Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL, STILL_ACTIVE},
        Security::{
            Authorization::ConvertSidToStringSidW, GetTokenInformation, TokenUser, TOKEN_QUERY,
            TOKEN_USER,
        },
        System::{
            Com::{
                CoCreateGuid, CoInitializeEx, CoTaskMemFree, CoUninitialize,
                COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
            },
            Threading::{
                GetCurrentProcess, GetExitCodeProcess, GetProcessId, OpenProcess, OpenProcessToken,
                QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
            },
        },
        UI::Shell::{
            FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, SHGetKnownFolderPath, ShellExecuteExW,
            KNOWN_FOLDER_FLAG, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
            SHELLEXECUTEINFOW,
        },
    },
};

const PREFIX: &str = r"\\.\pipe\BettBoxAI-Approval-";
const CHANNEL_TIMEOUT_MS: u32 = 90_000;

fn denied() -> String {
    "Administrator approval was cancelled or could not be verified. Keep protected applications held".into()
}

pub fn validate_endpoint(value: &str) -> Result<(), String> {
    match value.strip_prefix(PREFIX) {
        Some(suffix)
            if suffix.len() == 32
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            Ok(())
        }
        _ => Err(denied()),
    }
}

fn helper_arguments(endpoint: &str, parent_pid: u32) -> Result<String, String> {
    validate_endpoint(endpoint)?;
    if parent_pid == 0 {
        return Err(denied());
    }
    Ok(format!(
        "--managed-admin-helper --approval-pipe {endpoint} --parent-pid {parent_pid}"
    ))
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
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

struct ComApartment;
impl ComApartment {
    fn new() -> Result<Self, String> {
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) }
            .ok()
            .map_err(|_| denied())?;
        Ok(Self)
    }
}
impl Drop for ComApartment {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

fn known_folder(folder: &GUID) -> Result<PathBuf, String> {
    let value = unsafe { SHGetKnownFolderPath(folder, KNOWN_FOLDER_FLAG(0), HANDLE::default()) }
        .map_err(|_| denied())?;
    let path = unsafe { value.to_string() }
        .map(PathBuf::from)
        .map_err(|_| denied());
    unsafe {
        CoTaskMemFree(Some(value.0.cast()));
    }
    path
}

fn installed_cli() -> Result<PathBuf, String> {
    let path = std::env::current_exe().map_err(|_| denied())?;
    if crate::journal::has_reparse_point_in_chain(&path)
        || !path
            .file_name()
            .and_then(|v| v.to_str())
            .is_some_and(|v| v.eq_ignore_ascii_case("claudeguard-cli.exe"))
    {
        return Err(denied());
    }
    let roots = [FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86]
        .iter()
        .filter_map(|id| known_folder(id).ok())
        .collect::<Vec<_>>();
    crate::service_win::validate_managed_service_install_path(
        &path.with_file_name("claudeguard-daemon.exe"),
        &roots,
    )
    .map_err(|_| denied())?;
    std::fs::canonicalize(path).map_err(|_| denied())
}

fn alive(process: HANDLE) -> Result<(), String> {
    let mut code = 0;
    unsafe { GetExitCodeProcess(process, &mut code) }.map_err(|_| denied())?;
    if code != STILL_ACTIVE.0 as u32 {
        return Err(denied());
    }
    Ok(())
}

fn verify_image(process: HANDLE, expected: &Path) -> Result<(), String> {
    alive(process)?;
    let mut text = vec![0u16; 32_768];
    let mut length = text.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(text.as_mut_ptr()),
            &mut length,
        )
    }
    .map_err(|_| denied())?;
    let actual = PathBuf::from(String::from_utf16(&text[..length as usize]).map_err(|_| denied())?);
    if crate::journal::has_reparse_point_in_chain(&actual) {
        return Err(denied());
    }
    let actual = std::fs::canonicalize(actual).map_err(|_| denied())?;
    if !actual
        .as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&expected.as_os_str().to_string_lossy())
    {
        return Err(denied());
    }
    alive(process)
}

fn current_user_sid() -> Result<String, String> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|_| denied())?;
    let token = OwnedHandle(token);
    let mut needed = 0;
    let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut needed) };
    if needed < std::mem::size_of::<TOKEN_USER>() as u32 || needed > 65_536 {
        return Err(denied());
    }
    let mut bytes = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
    unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(bytes.as_mut_ptr().cast::<c_void>()),
            needed,
            &mut needed,
        )
    }
    .map_err(|_| denied())?;
    let user = unsafe { &*bytes.as_ptr().cast::<TOKEN_USER>() };
    let mut value = PWSTR::null();
    unsafe { ConvertSidToStringSidW(user.User.Sid, &mut value) }.map_err(|_| denied())?;
    let text = unsafe { value.to_string() }.map_err(|_| denied());
    unsafe {
        let _ = LocalFree(HLOCAL(value.0.cast()));
    }
    text
}

/// Ordinary UI keeps all secrets in stdin and this one authenticated local pipe.
/// The shell receives only an unpredictable endpoint and the parent's process ID.
pub fn request_approval(request: &PipeRequest) -> Result<PipeResponse, String> {
    crate::managed_admin::validate_input(request)?;
    let executable = installed_cli()?;
    // An alternate administrator account must be able to authenticate this exact
    // process. This grants only limited query access to our own process object.
    #[cfg(not(test))]
    crate::managed_identity_win::allow_ordinary_identity_queries().map_err(|_| denied())?;
    let id = unsafe { CoCreateGuid() }.map_err(|_| denied())?;
    let endpoint = format!("{PREFIX}{:032x}", id.to_u128());
    let sddl = format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{})",
        current_user_sid()?
    );
    let mut channel = PipeClient::create_approval_pipe(&endpoint, &sddl, CHANNEL_TIMEOUT_MS)
        .map_err(|_| denied())?;
    let arguments = wide(&helper_arguments(&endpoint, std::process::id())?);
    let verb = wide("runas");
    // canonicalize uses the extended path prefix. ShellExecuteEx accepts the
    // standard DOS path and receives no caller-provided shell command.
    let file = executable.as_os_str().to_string_lossy();
    let file = wide(file.strip_prefix(r"\\?\").unwrap_or(&file));
    let directory = executable
        .parent()
        .ok_or_else(denied)?
        .as_os_str()
        .to_string_lossy();
    let directory = wide(directory.strip_prefix(r"\\?\").unwrap_or(&directory));
    let _apartment = ComApartment::new()?;
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(arguments.as_ptr()),
        lpDirectory: PCWSTR(directory.as_ptr()),
        nShow: 0, // SW_HIDE applies to the helper, while Windows owns its UAC prompt.
        ..Default::default()
    };
    unsafe { ShellExecuteExW(&mut info) }.map_err(|_| denied())?;
    if info.hProcess.is_invalid() {
        return Err(denied());
    }
    let helper = OwnedHandle(info.hProcess);
    let pid = unsafe { GetProcessId(helper.0) };
    if pid == 0 {
        return Err(denied());
    }
    verify_image(helper.0, &executable)?;
    channel.accept_approval_client(pid).map_err(|_| denied())?;
    verify_image(helper.0, &executable)?;
    channel.call(request).map_err(|_| denied())
}

fn cancel_request(request: &PipeRequest) -> Option<PipeRequest> {
    match request {
        PipeRequest::GuardedBegin { request } => Some(PipeRequest::GuardedCancel {
            request_id: request.id.clone(),
        }),
        _ => None,
    }
}

/// Internal UAC child. No service action is accepted from an unverified process.
pub fn run_helper(endpoint: &str, parent_pid: u32) -> Result<(), String> {
    validate_endpoint(endpoint)?;
    if parent_pid == 0
        || parent_pid == std::process::id()
        || !cg_platform::access_win::is_elevated().unwrap_or(false)
    {
        return Err(denied());
    }
    let executable = installed_cli()?;
    let parent = OwnedHandle(
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, parent_pid) }
            .map_err(|_| denied())?,
    );
    verify_image(parent.0, &executable)?;
    let mut channel = PipeClient::connect(endpoint, 5_000).map_err(|_| denied())?;
    channel.set_call_timeout_ms(CHANNEL_TIMEOUT_MS);
    channel
        .verify_approval_server(parent_pid)
        .map_err(|_| denied())?;
    verify_image(parent.0, &executable)?;
    let request = channel.receive_approval_request().map_err(|_| denied())?;
    crate::managed_admin::validate_input(&request)?;
    let mut call = |input: &PipeRequest| {
        if !matches!(input, PipeRequest::GuardedCancel { .. }) {
            alive(parent.0)?;
        }
        // A timed-out connection may still contain a late response. A fresh
        // authenticated connection prevents that frame from satisfying cancel.
        let mut service =
            PipeClient::connect_managed(DEFAULT_PIPE_NAME, 3_000).map_err(|_| denied())?;
        let response = service.call(input).map_err(|_| denied())?;
        if !matches!(input, PipeRequest::GuardedCancel { .. }) {
            alive(parent.0)?;
        }
        Ok(response)
    };
    let mut response = crate::managed_admin::execute(&request, &mut call);
    if alive(parent.0).is_err() {
        if let Some(cancel) = cancel_request(&request) {
            response = crate::managed_admin::execute(&cancel, &mut call);
        }
    }
    if channel.send_approval_response(&response).is_err() {
        if let Some(cancel) = cancel_request(&request) {
            let _ = crate::managed_admin::execute(&cancel, &mut call);
        }
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_endpoint_is_a_fixed_local_prefix_and_one_guid() {
        let good = format!(r"\\.\pipe\BettBoxAI-Approval-{}", "a".repeat(32));
        assert!(validate_endpoint(&good).is_ok());
        for invalid in [
            String::new(),
            r"\\remote\pipe\BettBoxAI-Approval-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            format!("{good}\\other"),
            format!("{good}\" --restore"),
            good.replace("aaaaaaaa", "AAAAAAAA"),
            good.replace("Approval", "Other"),
            good[..good.len() - 1].into(),
        ] {
            assert!(validate_endpoint(&invalid).is_err());
        }
    }

    #[test]
    fn helper_arguments_contain_only_endpoint_and_parent_pid() {
        let endpoint = format!(r"\\.\pipe\BettBoxAI-Approval-{}", "a".repeat(32));
        assert_eq!(
            helper_arguments(&endpoint, 1234).unwrap(),
            format!("--managed-admin-helper --approval-pipe {endpoint} --parent-pid 1234")
        );
        assert!(helper_arguments(&endpoint, 0).is_err());
        assert!(helper_arguments(r"C:\private.json", 1234).is_err());
    }

    #[test]
    fn unpackaged_test_executables_are_rejected_before_any_uac_prompt() {
        assert!(installed_cli().is_err());
        assert!(request_approval(&PipeRequest::GetManagedStatus).is_err());
        let endpoint = format!("{PREFIX}{}", "a".repeat(32));
        assert!(run_helper(&endpoint, 0).is_err());
    }

    #[test]
    fn approval_acl_identity_is_the_current_local_user_sid() {
        let sid = current_user_sid().unwrap();
        assert!(sid.starts_with("S-1-"));
        assert!(sid
            .bytes()
            .all(|value| value.is_ascii_digit() || matches!(value, b'S' | b'-')));
    }
}
