//! Minimal process query access for ordinary clients authenticating the service.

use std::{ffi::c_void, ptr};
#[cfg(test)]
use windows::Win32::Foundation::BOOL;
#[cfg(not(test))]
use windows::Win32::{Foundation::HANDLE, System::Threading::GetCurrentProcess};
use windows::{
    core::{PCWSTR, PWSTR},
    Win32::{
        Foundation::{LocalFree, HLOCAL, WIN32_ERROR},
        Security::{Authorization::*, *},
        System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
    },
};

const QUERY: u32 = PROCESS_QUERY_LIMITED_INFORMATION.0;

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
impl LocalAllocation {
    fn sid(&self) -> PSID {
        PSID(self.0)
    }
}

fn checked(code: WIN32_ERROR, operation: &str) -> Result<(), String> {
    if code.0 == 0 {
        Ok(())
    } else {
        Err(format!("{operation} failed ({})", code.0))
    }
}

fn sid_text(sid: PSID) -> Result<String, String> {
    if sid.is_invalid() || !unsafe { IsValidSid(sid).as_bool() } {
        return Err("Invalid service access identity".into());
    }
    let mut text = PWSTR::null();
    unsafe { ConvertSidToStringSidW(sid, &mut text) }
        .map_err(|_| "Cannot format service access identity")?;
    let _allocation = LocalAllocation(text.0.cast());
    unsafe { text.to_string() }.map_err(|_| "Invalid service access identity text".into())
}

fn authenticated_users() -> Result<LocalAllocation, String> {
    let text: Vec<u16> = "S-1-5-11".encode_utf16().chain(Some(0)).collect();
    let mut sid = PSID::default();
    unsafe { ConvertStringSidToSidW(PCWSTR(text.as_ptr()), &mut sid) }
        .map_err(|_| "Cannot prepare service access identity")?;
    Ok(LocalAllocation(sid.0))
}

fn acl_entries(acl: *mut ACL) -> Result<Vec<(u8, u8, u32, String)>, String> {
    if acl.is_null() || !unsafe { IsValidAcl(acl).as_bool() } {
        return Err("Invalid service process ACL".into());
    }
    let mut entries = Vec::new();
    for index in 0..unsafe { (*acl).AceCount } as u32 {
        let mut raw = ptr::null_mut();
        unsafe { GetAce(acl, index, &mut raw) }
            .map_err(|_| "Cannot read service process access entry")?;
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        if ![0, 1].contains(&header.AceType)
            || (header.AceSize as usize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>()
        {
            return Err("Unsupported service process access entry".into());
        }
        let entry = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = PSID((&entry.SidStart as *const u32).cast_mut().cast());
        entries.push((header.AceType, header.AceFlags, entry.Mask, sid_text(sid)?));
    }
    Ok(entries)
}

fn verify_query_acl(acl: *mut ACL, user: PSID) -> Result<(), String> {
    let entries = acl_entries(acl)?;
    let allowed: Vec<_> = entries
        .iter()
        .filter(|entry| entry.0 == 0 && entry.3 == "S-1-5-11")
        .collect();
    if allowed.len() != 1 || allowed[0].1 != 0 || allowed[0].2 != QUERY {
        return Err("The service process identity access is not limited to queries".into());
    }
    let trustee = TRUSTEE_W {
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_GROUP,
        ptstrName: PWSTR(user.0.cast()),
        ..Default::default()
    };
    let mut effective = 0;
    checked(
        unsafe { GetEffectiveRightsFromAclW(acl, &trustee, &mut effective) },
        "Read service identity query rights",
    )?;
    if effective & QUERY != QUERY {
        return Err("Service identity query permission readback mismatch".into());
    }
    Ok(())
}

fn identity_query_acl(old: *mut ACL) -> Result<(LocalAllocation, LocalAllocation), String> {
    let entries = acl_entries(old)?;
    if entries
        .iter()
        .any(|entry| entry.0 == 1 && entry.3 == "S-1-5-11")
    {
        return Err("Existing service identity access denial must be preserved".into());
    }
    if entries.iter().any(|entry| {
        entry.0 == 0 && entry.3 == "S-1-5-11" && (entry.1 != 0 || entry.2 & !QUERY != 0)
    }) {
        return Err("Unexpected existing service identity access".into());
    }
    let user = authenticated_users()?;
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: QUERY,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: ACE_FLAGS(0),
        Trustee: TRUSTEE_W {
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_GROUP,
            ptstrName: PWSTR(user.0.cast()),
            ..Default::default()
        },
    };
    let mut acl = ptr::null_mut();
    let code = unsafe { SetEntriesInAclW(Some(&[entry]), Some(old), &mut acl) };
    let changed = LocalAllocation(acl.cast());
    checked(code, "Prepare service identity query access")?;
    verify_query_acl(acl, user.sid())?;
    let unrelated = |entries: Vec<(u8, u8, u32, String)>| {
        entries
            .into_iter()
            .filter(|entry| entry.3 != "S-1-5-11")
            .collect::<Vec<_>>()
    };
    if unrelated(entries) != unrelated(acl_entries(acl)?) {
        return Err("Existing service process permissions changed unexpectedly".into());
    }
    Ok((changed, user))
}

#[cfg(not(test))]
fn read_process_acl(process: HANDLE) -> Result<(LocalAllocation, *mut ACL), String> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let mut acl = ptr::null_mut();
    let code = unsafe {
        GetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut acl),
            None,
            Some(&mut descriptor),
        )
    };
    let allocation = LocalAllocation(descriptor.0);
    checked(code, "Read service process access")?;
    Ok((allocation, acl))
}

/// Called by the service runtime after fail-closed initialization and before
/// publishing its pipe. The only target is this process, never an arbitrary PID.
#[cfg(not(test))]
pub(crate) fn allow_ordinary_identity_queries() -> Result<(), String> {
    let process = unsafe { GetCurrentProcess() };
    let (_descriptor, old) = read_process_acl(process)?;
    let (updated, user) = identity_query_acl(old)?;
    checked(
        unsafe {
            SetSecurityInfo(
                process,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                PSID::default(),
                PSID::default(),
                Some(updated.0.cast()),
                None,
            )
        },
        "Set service identity query access",
    )?;
    let (_readback, actual) = read_process_acl(process)?;
    verify_query_acl(actual, user.sid())?;
    if acl_entries(actual)? != acl_entries(updated.0.cast())? {
        return Err("Service process permission readback changed existing entries".into());
    }
    Ok(())
}

#[cfg(test)]
struct SecurityDescriptor(LocalAllocation);
#[cfg(test)]
impl SecurityDescriptor {
    fn parse(text: &str) -> Result<Self, String> {
        let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                1,
                &mut descriptor,
                None,
            )
        }
        .map_err(|_| "Invalid test descriptor")?;
        Ok(Self(LocalAllocation(descriptor.0)))
    }
    fn acl(&self) -> Result<*mut ACL, String> {
        let mut present = BOOL::default();
        let mut defaulted = BOOL::default();
        let mut acl = ptr::null_mut();
        unsafe {
            GetSecurityDescriptorDacl(
                PSECURITY_DESCRIPTOR(self.0 .0),
                &mut present,
                &mut acl,
                &mut defaulted,
            )
        }
        .map_err(|_| "Invalid test DACL")?;
        if !present.as_bool() {
            return Err("Test DACL is missing".into());
        }
        Ok(acl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_identity_access_only_adds_the_limited_query_bit() {
        let source = SecurityDescriptor::parse("D:(A;;GA;;;SY)(A;;GA;;;BA)").unwrap();
        let before = acl_entries(source.acl().unwrap()).unwrap();
        let (changed, user) = identity_query_acl(source.acl().unwrap()).unwrap();
        let after = acl_entries(changed.0.cast()).unwrap();
        assert_eq!(after.len(), before.len() + 1);
        assert_eq!(
            after
                .iter()
                .filter(|entry| entry.3 != "S-1-5-11")
                .cloned()
                .collect::<Vec<_>>(),
            before
        );
        assert_eq!(
            after.iter().find(|entry| entry.3 == "S-1-5-11").unwrap(),
            &(0, 0, 0x1000, "S-1-5-11".into())
        );
        verify_query_acl(changed.0.cast(), user.sid()).unwrap();
    }

    #[test]
    fn repeated_identity_access_preparation_has_the_same_effective_rights() {
        let source = SecurityDescriptor::parse("D:(A;;0x1000;;;AU)(A;;GA;;;SY)").unwrap();
        let (changed, user) = identity_query_acl(source.acl().unwrap()).unwrap();
        assert_eq!(
            acl_entries(changed.0.cast())
                .unwrap()
                .iter()
                .filter(|entry| entry.3 == "S-1-5-11")
                .count(),
            1
        );
        verify_query_acl(changed.0.cast(), user.sid()).unwrap();
    }

    #[test]
    fn existing_query_denial_is_preserved_and_refuses_preparation() {
        let source = SecurityDescriptor::parse("D:(D;;0x1000;;;AU)(A;;GA;;;SY)").unwrap();
        assert!(identity_query_acl(source.acl().unwrap()).is_err());
    }

    #[test]
    fn unexpectedly_broad_authenticated_user_access_is_rejected() {
        for right in ["GA", "0x1010", "0x1040", "0x11000", "0x41000", "0x1001"] {
            let source =
                SecurityDescriptor::parse(&format!("D:(A;;{right};;;AU)(A;;GA;;;SY)")).unwrap();
            assert!(identity_query_acl(source.acl().unwrap()).is_err());
        }
    }

    #[test]
    fn a_null_process_acl_is_rejected() {
        assert!(identity_query_acl(std::ptr::null_mut()).is_err());
    }
}
