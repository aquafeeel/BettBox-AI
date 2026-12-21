//! User-session creation of managed AppContainer processes.

use cg_protocol::ManagedGuardStatus;
use serde::Deserialize;

mod native;

pub(crate) fn prepare_program_access(program: &str) -> Result<(), String> {
    native::prepare_program_access(program)
}

/// Runs a headless application in the current user's managed AppContainer.
/// The launcher stays alive while its job contains any application process.
pub fn launch(bytes: &[u8]) -> Result<serde_json::Value, String> {
    if bytes.is_empty() || bytes.len() > crate::ipc_pipe::MAX_REQUEST_FRAME_BYTES {
        return Err("Protected launch input exceeds the allowed size".into());
    }
    let request: ManagedLaunchRequest =
        serde_json::from_slice(bytes).map_err(|_| "Invalid protected launch input".to_string())?;
    validate_launch_input(&request)?;
    native::run(request)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedLaunchRequest {
    pub program: String,
    #[serde(default)]
    pub arguments: Vec<String>,
    pub working_directory: String,
    /// The caller explicitly accepts read access to the executable directory
    /// and write access to the selected project for the managed package.
    #[serde(default)]
    pub allow_directory_access: bool,
}

fn quote_argument(value: &str) -> String {
    let mut quoted = String::from("\"");
    let mut slashes = 0;
    for ch in value.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        if ch == '"' {
            quoted.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
        } else {
            quoted.extend(std::iter::repeat_n('\\', slashes));
        }
        quoted.push(ch);
        slashes = 0;
    }
    quoted.extend(std::iter::repeat_n('\\', slashes * 2));
    quoted.push('"');
    quoted
}

fn validate_launch_input(request: &ManagedLaunchRequest) -> Result<(), String> {
    let path_is_local = |value: &str| {
        let bytes = value.as_bytes();
        bytes.len() > 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
            && !value.contains(['\0', '\r', '\n', '"', '/'])
            && !value[2..].contains(':')
            && value[3..].split('\\').all(|part| {
                !part.is_empty() && part != "." && part != ".." && !part.ends_with(['.', ' '])
            })
    };
    if !path_is_local(&request.program)
        || !request.program.to_ascii_lowercase().ends_with(".exe")
        || !path_is_local(&request.working_directory)
        || !request.allow_directory_access
        || request.arguments.len() > 128
        || request.arguments.iter().any(|arg| arg.contains('\0'))
    {
        return Err("Select a local executable and an explicit project directory".into());
    }
    let length = std::iter::once(&request.program)
        .chain(request.arguments.iter())
        .map(|part| quote_argument(part).encode_utf16().count() + 1)
        .sum::<usize>();
    if length >= 32_767 {
        return Err("The protected launch command is too long".into());
    }
    Ok(())
}

fn validate_launch_status(
    state: &ManagedGuardStatus,
    program: &str,
    now: u64,
) -> Result<(), String> {
    if !state.enrolled
        || state.service_boot_id.is_empty()
        || state.generation == 0
        || state.phase != "active"
        || state.blocked_verified
        || !state.core_verified
        || state.proxy_port != 17890
        || state.expected_ip.is_none()
        || state.expected_ip != state.observed_ip
        || !state
            .checked_at
            .is_some_and(|at| at <= now && now - at <= 30)
        || !state
            .program_paths
            .iter()
            .any(|path| path.eq_ignore_ascii_case(program))
    {
        return Err(
            "The fixed residential route and selected program must be verified before launch"
                .into(),
        );
    }
    Ok(())
}

fn same_launch_transaction(
    before: &ManagedGuardStatus,
    after: &ManagedGuardStatus,
) -> Result<(), String> {
    if before.service_boot_id != after.service_boot_id
        || before.generation != after.generation
        || before.expected_ip != after.expected_ip
    {
        return Err("The protection transaction changed before application startup".into());
    }
    Ok(())
}

fn managed_environment(values: Vec<(String, String)>) -> Result<Vec<u16>, String> {
    let mut entries = std::collections::BTreeMap::new();
    for (key, value) in values {
        if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
            return Err("Invalid application environment".into());
        }
        entries.insert(key.to_uppercase(), (key, value));
    }
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        entries.insert(key.into(), (key.into(), "http://127.0.0.1:17890".into()));
    }
    for (key, value) in [("NO_PROXY", ""), ("NODE_USE_ENV_PROXY", "1")] {
        entries.insert(key.into(), (key.into(), value.into()));
    }
    let mut result = Vec::new();
    for (_, (key, value)) in entries {
        result.extend(format!("{key}={value}").encode_utf16());
        result.push(0);
    }
    result.push(0);
    if result.len() > 131_072 {
        return Err("Application environment exceeds the allowed size".into());
    }
    Ok(result)
}

fn path_within(value: &str, root: &str) -> bool {
    let value = value.trim_end_matches('\\').to_lowercase();
    let root = root.trim_end_matches('\\').to_lowercase();
    value == root
        || value
            .strip_prefix(&root)
            .is_some_and(|suffix| suffix.starts_with('\\'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cg_protocol::ManagedGuardStatus;

    #[test]
    fn windows_arguments_preserve_empty_quotes_and_trailing_slashes() {
        assert_eq!(quote_argument(""), "\"\"");
        assert_eq!(quote_argument("plain"), "\"plain\"");
        assert_eq!(quote_argument("two words"), "\"two words\"");
        assert_eq!(quote_argument("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_argument("C:\\path\\"), "\"C:\\path\\\\\"");
        assert_eq!(quote_argument("a\\\"b"), "\"a\\\\\\\"b\"");
    }

    fn active() -> ManagedGuardStatus {
        ManagedGuardStatus {
            enrolled: true,
            service_boot_id: "boot-a".into(),
            generation: 3,
            phase: "active".into(),
            blocked_verified: false,
            core_verified: true,
            proxy_port: 17890,
            expected_ip: Some("198.51.100.20".into()),
            observed_ip: Some("198.51.100.20".into()),
            checked_at: Some(100),
            program_paths: vec![r"C:\Apps\agent.exe".into()],
            lab_build: true,
            message: String::new(),
            notification: Default::default(),
        }
    }

    #[test]
    fn launch_requires_fresh_active_service_and_exact_enrolled_path() {
        let state = active();
        assert!(validate_launch_status(&state, r"c:\apps\AGENT.exe", 110).is_ok());
        assert!(validate_launch_status(&state, r"C:\Apps\other.exe", 110).is_err());
        for index in 0..12 {
            let mut changed = state.clone();
            match index {
                0 => changed.enrolled = false,
                1 => changed.service_boot_id.clear(),
                2 => changed.generation = 0,
                3 => changed.phase = "held".into(),
                4 => changed.blocked_verified = true,
                5 => changed.core_verified = false,
                6 => changed.proxy_port = 7890,
                7 => changed.expected_ip = None,
                8 => changed.observed_ip = Some("203.0.113.44".into()),
                9 => changed.checked_at = None,
                10 => changed.checked_at = Some(79),
                11 => changed.checked_at = Some(111),
                _ => unreachable!(),
            }
            assert!(validate_launch_status(&changed, r"C:\Apps\agent.exe", 110).is_err());
        }
    }

    #[test]
    fn launch_input_rejects_oversized_or_ambiguous_command_lines() {
        let mut request = ManagedLaunchRequest {
            program: r"C:\Apps\agent.exe".into(),
            arguments: vec!["--stdio".into()],
            working_directory: r"C:\Work\project".into(),
            allow_directory_access: true,
        };
        assert!(validate_launch_input(&request).is_ok());
        request.arguments.push("bad\0argument".into());
        assert!(validate_launch_input(&request).is_err());
        request.arguments = vec!["x".repeat(32_768)];
        assert!(validate_launch_input(&request).is_err());
        request.arguments.clear();
        request.program = r"C:\Apps\agent.cmd".into();
        assert!(validate_launch_input(&request).is_err());
        request.program = r"\\server\share\agent.exe".into();
        assert!(validate_launch_input(&request).is_err());
    }

    #[test]
    fn launch_rejects_path_aliases_and_requires_explicit_directory_access() {
        let mut request = ManagedLaunchRequest {
            program: r"C:\Apps\agent.exe".into(),
            arguments: vec![],
            working_directory: r"C:\Work\project".into(),
            allow_directory_access: false,
        };
        assert!(validate_launch_input(&request).is_err());
        request.allow_directory_access = true;
        for program in [
            r"C:\Apps\..\agent.exe",
            r"C:\Apps\.\agent.exe",
            r"C:\Apps.\agent.exe",
            r"C:\Apps \agent.exe",
            r"C:\Apps\agent:stream.exe",
            r"C:\Apps\\agent.exe",
            r"C:/Apps/agent.exe",
        ] {
            request.program = program.into();
            assert!(validate_launch_input(&request).is_err(), "{program}");
        }
        request.program = r"C:\Apps\agent.exe".into();
        request.working_directory = r"C:\".into();
        assert!(validate_launch_input(&request).is_err());
    }

    #[test]
    fn environment_cannot_inherit_a_direct_proxy_bypass() {
        let plan = managed_environment(vec![
            ("Path".into(), "C:\\Tools".into()),
            ("HTTPS_PROXY".into(), "http://wrong:7890".into()),
            ("http_proxy".into(), "http://wrong:7890".into()),
            ("NO_PROXY".into(), "*".into()),
            ("NODE_USE_ENV_PROXY".into(), "0".into()),
        ])
        .unwrap();
        let decoded = String::from_utf16(&plan).unwrap();
        assert!(decoded.contains("Path=C:\\Tools\0"));
        assert!(decoded.contains("HTTPS_PROXY=http://127.0.0.1:17890\0"));
        assert!(decoded.contains("HTTP_PROXY=http://127.0.0.1:17890\0"));
        assert!(decoded.contains("NO_PROXY=\0"));
        assert!(decoded.contains("NODE_USE_ENV_PROXY=1\0"));
        assert!(!decoded.contains("wrong:7890") && !decoded.contains("NO_PROXY=*"));
        assert!(plan.ends_with(&[0, 0]));
        assert!(managed_environment(vec![("BAD=KEY".into(), "x".into())]).is_err());
        assert!(managed_environment(vec![("KEY".into(), "bad\0value".into())]).is_err());
    }

    #[test]
    fn suspended_launch_rejects_a_changed_service_generation() {
        let state = active();
        assert!(same_launch_transaction(&state, &state).is_ok());
        for change in 0..3 {
            let mut other = state.clone();
            match change {
                0 => other.generation += 1,
                1 => other.service_boot_id = "boot-b".into(),
                _ => other.expected_ip = Some("203.0.113.9".into()),
            }
            assert!(same_launch_transaction(&state, &other).is_err());
        }
    }

    #[test]
    fn permission_scope_comparison_is_case_insensitive_and_component_bounded() {
        assert!(path_within(r"c:\WINDOWS\Temp", r"C:\Windows"));
        assert!(path_within(r"C:\Windows", r"c:\WINDOWS\"));
        assert!(path_within(r"C:\Apps\Tool", r"C:\"));
        assert!(!path_within(r"C:\Windows-tools", r"C:\Windows"));
        assert!(!path_within(r"D:\Windows", r"C:\Windows"));
    }
}
