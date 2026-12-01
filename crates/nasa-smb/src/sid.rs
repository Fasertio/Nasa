//! Pure conversion of Win32 SIDs and ACEs into [`nasa_core`] types.
//!
//! Everything here operates on already-retrieved SID/ACL byte layouts, with
//! no network or named-account-resolution calls of its own, so it can be
//! unit-tested against SIDs built entirely in-process.

use nasa_core::{AcePermissions, AcePrincipal};
use windows::Win32::Security::{
    GetSidIdentifierAuthority, GetSidSubAuthority, GetSidSubAuthorityCount, PSID,
};

/// The `SECURITY_NT_AUTHORITY` identifier authority (`5`), shared by every
/// well-known SID this module recognizes.
const NT_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 5];
/// The `SECURITY_WORLD_SID_AUTHORITY` identifier authority (`1`), used by
/// the `Everyone` SID.
const WORLD_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 1];

/// `SECURITY_NT_NON_UNIQUE` (`21`), the first sub-authority of every
/// domain-relative SID (`S-1-5-21-...`).
const NON_UNIQUE_DOMAIN: u32 = 21;
/// RID of the `BUILTIN\Users` alias (`S-1-5-32-545`).
const BUILTIN_USERS_RID: u32 = 545;
/// The `BUILTIN` sub-authority (`S-1-5-32-...`).
const BUILTIN_AUTHORITY: u32 = 32;
/// RID of the `Domain Users` group, relative to a domain SID.
const DOMAIN_USERS_RID: u32 = 513;
/// RID of the `Domain Computers` group, relative to a domain SID.
const DOMAIN_COMPUTERS_RID: u32 = 515;

/// Reads the identifier authority and sub-authorities out of a live `PSID`.
///
/// # Safety
/// `sid` must point at a valid, initialized SID for the duration of the
/// call (as returned by `GetAce`, `LookupAccountNameW`, or similar Win32
/// APIs that hand back a `PSID` embedded in caller-owned memory).
unsafe fn read_sid(sid: PSID) -> ([u8; 6], Vec<u32>) {
    // SAFETY: caller guarantees `sid` is valid; `GetSidIdentifierAuthority`
    // and `GetSidSubAuthorityCount` never fail for a well-formed SID.
    let authority = unsafe { (*GetSidIdentifierAuthority(sid)).Value };
    let count = unsafe { *GetSidSubAuthorityCount(sid) };
    let sub_authorities = (0..count)
        .map(|i| unsafe { *GetSidSubAuthority(sid, u32::from(i)) })
        .collect();
    (authority, sub_authorities)
}

/// Classifies a SID into the well-known excessive-privilege vocabulary, or
/// [`AcePrincipal::Other`] carrying `fallback_name` when it does not match
/// any of the recognized broad principals.
///
/// # Safety
/// Same contract as [`read_sid`]: `sid` must be a valid, live `PSID`.
pub(crate) unsafe fn classify_sid(sid: PSID, fallback_name: impl Into<String>) -> AcePrincipal {
    let (authority, sub_authorities) = unsafe { read_sid(sid) };
    classify_sid_parts(&authority, &sub_authorities, fallback_name)
}

/// The authority/sub-authority based classification, split out from
/// [`classify_sid`] so unit tests can exercise it without constructing a
/// live `PSID`.
fn classify_sid_parts(
    authority: &[u8; 6],
    sub_authorities: &[u32],
    fallback_name: impl Into<String>,
) -> AcePrincipal {
    match (authority, sub_authorities) {
        (a, [0]) if *a == WORLD_AUTHORITY => AcePrincipal::Everyone,
        (a, [11]) if *a == NT_AUTHORITY => AcePrincipal::AuthenticatedUsers,
        (a, [auth, BUILTIN_USERS_RID]) if *a == NT_AUTHORITY && *auth == BUILTIN_AUTHORITY => {
            AcePrincipal::BuiltinUsers
        }
        (a, [NON_UNIQUE_DOMAIN, .., rid]) if *a == NT_AUTHORITY && *rid == DOMAIN_USERS_RID => {
            AcePrincipal::DomainUsers
        }
        (a, [NON_UNIQUE_DOMAIN, .., rid]) if *a == NT_AUTHORITY && *rid == DOMAIN_COMPUTERS_RID => {
            AcePrincipal::DomainComputers
        }
        _ => AcePrincipal::Other(fallback_name.into()),
    }
}

/// Collapses a raw Win32 `ACCESS_MASK` into the read/write/full-control
/// questions [`AcePermissions`] cares about.
///
/// Share-level (`SHARE_INFO_502`) and NTFS-level security descriptors both
/// express permissions as standard file-object access masks, so one
/// classifier covers both.
pub(crate) fn classify_access_mask(mask: u32) -> AcePermissions {
    // Standard file-object generic rights (winnt.h): these are the bit
    // patterns NetShareGetInfo/GetNamedSecurityInfoW populate for
    // read/write/full-control grants on a share or directory ACE.
    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;

    let full_control =
        mask & FILE_ALL_ACCESS == FILE_ALL_ACCESS || mask & GENERIC_ALL == GENERIC_ALL;
    let read = full_control
        || mask & FILE_GENERIC_READ == FILE_GENERIC_READ
        || mask & GENERIC_READ == GENERIC_READ;
    let write = full_control
        || mask & FILE_GENERIC_WRITE == FILE_GENERIC_WRITE
        || mask & GENERIC_WRITE == GENERIC_WRITE;

    AcePermissions {
        read,
        write,
        full_control,
    }
}

/// Returns `true` if `name` is one of the administrative shares Windows
/// creates automatically (`ADMIN$`, `IPC$`, and any single-drive-letter
/// share such as `C$`), matching PowerHuntShares' default filtering.
pub(crate) fn is_administrative_share(name: &str) -> bool {
    if name.eq_ignore_ascii_case("ADMIN$") || name.eq_ignore_ascii_case("IPC$") {
        return true;
    }
    let mut chars = name.chars();
    match (chars.next(), chars.next(), chars.next()) {
        (Some(drive), Some('$'), None) => drive.is_ascii_alphabetic(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everyone_sid_classifies_as_everyone() {
        assert_eq!(
            classify_sid_parts(&WORLD_AUTHORITY, &[0], "S-1-1-0"),
            AcePrincipal::Everyone
        );
    }

    #[test]
    fn authenticated_users_sid_classifies_correctly() {
        assert_eq!(
            classify_sid_parts(&NT_AUTHORITY, &[11], "S-1-5-11"),
            AcePrincipal::AuthenticatedUsers
        );
    }

    #[test]
    fn builtin_users_sid_classifies_correctly() {
        assert_eq!(
            classify_sid_parts(&NT_AUTHORITY, &[32, 545], "S-1-5-32-545"),
            AcePrincipal::BuiltinUsers
        );
    }

    #[test]
    fn builtin_administrators_is_not_misclassified_as_builtin_users() {
        // S-1-5-32-544 (BUILTIN\Administrators) must not be conflated with
        // BUILTIN\Users (545): only the exact RID matches.
        let principal = classify_sid_parts(&NT_AUTHORITY, &[32, 544], "S-1-5-32-544");
        assert_eq!(principal, AcePrincipal::Other("S-1-5-32-544".to_string()));
    }

    #[test]
    fn domain_users_sid_classifies_correctly_for_any_domain() {
        // S-1-5-21-<domain>-513, two different domains, same RID.
        let domain_a = classify_sid_parts(&NT_AUTHORITY, &[21, 111, 222, 333, 513], "a");
        let domain_b = classify_sid_parts(&NT_AUTHORITY, &[21, 999, 888, 777, 513], "b");
        assert_eq!(domain_a, AcePrincipal::DomainUsers);
        assert_eq!(domain_b, AcePrincipal::DomainUsers);
    }

    #[test]
    fn domain_computers_sid_classifies_correctly() {
        let principal = classify_sid_parts(&NT_AUTHORITY, &[21, 111, 222, 333, 515], "c");
        assert_eq!(principal, AcePrincipal::DomainComputers);
    }

    #[test]
    fn a_specific_domain_user_rid_is_not_excessive_principal() {
        // A specific user account, RID 1105, must fall through to `Other`.
        let principal = classify_sid_parts(
            &NT_AUTHORITY,
            &[21, 111, 222, 333, 1105],
            "CORP\\svc-backup",
        );
        assert_eq!(
            principal,
            AcePrincipal::Other("CORP\\svc-backup".to_string())
        );
    }

    #[test]
    fn unrecognized_authority_falls_back_to_other_with_given_name() {
        let local_authority = [0, 0, 0, 0, 0, 2]; // SECURITY_LOCAL_SID_AUTHORITY
        let principal = classify_sid_parts(&local_authority, &[0], "S-1-2-0");
        assert_eq!(principal, AcePrincipal::Other("S-1-2-0".to_string()));
    }

    #[test]
    fn full_control_mask_implies_read_and_write() {
        let perms = classify_access_mask(0x001F_01FF);
        assert!(perms.full_control);
        assert!(perms.grants_read());
        assert!(perms.grants_write());
    }

    #[test]
    fn generic_all_mask_implies_full_control() {
        let perms = classify_access_mask(0x1000_0000);
        assert!(perms.full_control);
    }

    #[test]
    fn read_only_mask_does_not_grant_write() {
        let perms = classify_access_mask(0x0012_0089);
        assert!(perms.read);
        assert!(!perms.write);
        assert!(!perms.full_control);
    }

    #[test]
    fn write_only_mask_does_not_grant_read() {
        let perms = classify_access_mask(0x0012_0116);
        assert!(perms.write);
        assert!(!perms.read);
    }

    #[test]
    fn unrelated_bits_grant_neither_read_nor_write() {
        // e.g. DELETE | SYNCHRONIZE only, no generic read/write bits set.
        let perms = classify_access_mask(0x0010_0000 | 0x0001_0000);
        assert!(!perms.read);
        assert!(!perms.write);
        assert!(!perms.full_control);
    }

    #[test]
    fn ipc_and_admin_shares_are_administrative() {
        assert!(is_administrative_share("IPC$"));
        assert!(is_administrative_share("ipc$"));
        assert!(is_administrative_share("ADMIN$"));
    }

    #[test]
    fn drive_letter_shares_are_administrative() {
        assert!(is_administrative_share("C$"));
        assert!(is_administrative_share("z$"));
    }

    #[test]
    fn ordinary_shares_are_not_administrative() {
        assert!(!is_administrative_share("Finance$"));
        assert!(!is_administrative_share("Public"));
        assert!(!is_administrative_share("Users"));
    }

    #[test]
    fn two_letter_prefix_is_not_an_administrative_share() {
        // "AB$" is a real (if unusual) share name, not a drive-letter share.
        assert!(!is_administrative_share("AB$"));
    }
}
