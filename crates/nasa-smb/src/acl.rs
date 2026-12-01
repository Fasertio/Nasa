//! ACE enumeration from a Win32 security descriptor's DACL.

use crate::error::SmbError;
use crate::sid::{classify_access_mask, classify_sid};
use nasa_core::AceEntry;
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    GetAce, GetSecurityDescriptorDacl, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, PSECURITY_DESCRIPTOR,
    PSID,
};
use windows::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

/// Walks the DACL of `security_descriptor` and converts every
/// `ACCESS_ALLOWED` entry into an [`AceEntry`].
///
/// Non-allow entries (deny, audit, object-specific ACEs) are skipped: they
/// do not grant access, so they cannot make a share's permissions
/// excessive, which is the only question this crate's ACL model answers.
///
/// # Safety
/// `security_descriptor` must be a valid, non-null security descriptor
/// (self-relative or absolute) for the duration of the call, as returned by
/// `NetShareGetInfo` or `GetNamedSecurityInfoW`.
pub(crate) unsafe fn aces_from_security_descriptor(
    security_descriptor: PSECURITY_DESCRIPTOR,
    host: &str,
    share: &str,
) -> Result<Vec<AceEntry>, SmbError> {
    let mut dacl_present = windows::core::BOOL(0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted = windows::core::BOOL(0);

    // SAFETY: `security_descriptor` is valid per this function's contract;
    // the three out-parameters are live local variables.
    unsafe {
        GetSecurityDescriptorDacl(
            security_descriptor,
            &mut dacl_present,
            &mut dacl,
            &mut dacl_defaulted,
        )
    }
    .map_err(|source| SmbError::NtfsAcl {
        host: host.to_string(),
        share: share.to_string(),
        source,
    })?;

    if !dacl_present.as_bool() || dacl.is_null() {
        // No DACL means no explicit grants to report; an absent DACL is
        // not an error, it is an ACL with zero allow-ACEs.
        return Ok(Vec::new());
    }

    // SAFETY: `dacl` was just reported non-null by `GetSecurityDescriptorDacl`.
    let ace_count = unsafe { (*dacl).AceCount };
    let mut entries = Vec::with_capacity(ace_count as usize);

    for index in 0..u32::from(ace_count) {
        let mut ace_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `dacl` is a valid ACL with at least `ace_count` entries;
        // `index` is within that range.
        unsafe { GetAce(dacl, index, &mut ace_ptr) }.map_err(|source| SmbError::NtfsAcl {
            host: host.to_string(),
            share: share.to_string(),
            source,
        })?;
        if ace_ptr.is_null() {
            continue;
        }

        // SAFETY: every ACE begins with an ACE_HEADER; `ace_ptr` points at
        // a live ACE just returned by `GetAce`.
        let header = unsafe { *ace_ptr.cast::<ACE_HEADER>() };
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8 {
            continue;
        }

        // SAFETY: the ACE's type was just confirmed to be
        // `ACCESS_ALLOWED_ACE_TYPE`, so this cast matches its real layout.
        let allowed = unsafe { &*ace_ptr.cast::<ACCESS_ALLOWED_ACE>() };
        // SAFETY: `SidStart` is the first DWORD of an inline SID, per the
        // documented `ACCESS_ALLOWED_ACE` layout; the full SID is valid
        // for at least as long as the enclosing ACE buffer.
        let sid = PSID(std::ptr::addr_of!(allowed.SidStart) as *mut core::ffi::c_void);
        let fallback_name = sid_to_string(sid).unwrap_or_else(|| "<unresolvable-sid>".to_string());

        // SAFETY: `sid` points into the live ACE buffer just read above.
        let principal = unsafe { classify_sid(sid, fallback_name) };
        let permissions = classify_access_mask(allowed.Mask);

        entries.push(AceEntry {
            principal,
            permissions,
        });
    }

    Ok(entries)
}

/// Best-effort `S-1-5-...` string rendering of a SID, used only to label
/// [`nasa_core::AcePrincipal::Other`] when a SID doesn't match a
/// well-known principal. Returns `None` rather than failing the whole ACL
/// read if the conversion itself fails.
///
/// # Safety
/// `sid` must be a valid, live `PSID`.
unsafe fn sid_to_string(sid: PSID) -> Option<String> {
    let mut pwstr = windows::core::PWSTR::null();
    // SAFETY: caller guarantees `sid` is valid; `pwstr` is a live local
    // written on success.
    unsafe { ConvertSidToStringSidW(sid, &mut pwstr) }.ok()?;
    // SAFETY: `pwstr` was just populated by `ConvertSidToStringSidW` and is
    // a NUL-terminated wide string owned by this call until freed below.
    let rendered = unsafe { pwstr.to_string() }.ok();
    // SAFETY: `pwstr` was allocated by `ConvertSidToStringSidW`, which
    // documents `LocalFree` as the matching deallocator.
    unsafe {
        windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(
            pwstr.0.cast(),
        )))
    };
    rendered
}
