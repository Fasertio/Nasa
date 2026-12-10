/// Well-known security principals that, when granted read or write access,
/// make a share's ACL "excessive" (overly broad for a domain file share).
///
/// This mirrors the excessive-privilege vocabulary PowerHuntShares reports
/// against; any other principal (a specific user, a scoped security group,
/// `BUILTIN\Administrators`, ...) is represented as [`AcePrincipal::Other`]
/// and is never treated as excessive by [`is_excessive_privilege`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum AcePrincipal {
    /// The `Everyone` well-known SID (`S-1-1-0`).
    Everyone,
    /// The `Authenticated Users` well-known SID (`S-1-5-11`).
    AuthenticatedUsers,
    /// The local `BUILTIN\Users` group.
    BuiltinUsers,
    /// The domain `Domain Users` group.
    DomainUsers,
    /// The domain `Domain Computers` group.
    DomainComputers,
    /// Any other principal, identified by its resolved name or SID string.
    Other(String),
}

/// The effective permissions an [`AceEntry`] grants, collapsed from the
/// underlying Windows access mask into the three questions a share-ACL
/// audit cares about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct AcePermissions {
    /// Grants read/list access (e.g. `FILE_GENERIC_READ`).
    pub read: bool,
    /// Grants write/modify access (e.g. `FILE_GENERIC_WRITE`).
    pub write: bool,
    /// Grants `FULL_CONTROL`, which implies both read and write.
    pub full_control: bool,
}

impl AcePermissions {
    /// Whether this permission set grants read access, directly or via
    /// full control.
    pub fn grants_read(&self) -> bool {
        self.read || self.full_control
    }

    /// Whether this permission set grants write access, directly or via
    /// full control.
    pub fn grants_write(&self) -> bool {
        self.write || self.full_control
    }
}

/// A single access control entry on a share or NTFS security descriptor:
/// which principal, and what it is allowed to do.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AceEntry {
    /// The principal this entry grants access to.
    pub principal: AcePrincipal,
    /// The permissions granted to `principal`.
    pub permissions: AcePermissions,
}

/// The combined share-level and NTFS-level ACL collected for one share.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ShareAcl {
    /// ACEs from the share's own security descriptor
    /// (`NetShareGetInfo` level 502).
    pub share_aces: Vec<AceEntry>,
    /// ACEs from the NTFS security descriptor on the share's filesystem
    /// root (`GetNamedSecurityInfoW`).
    pub ntfs_aces: Vec<AceEntry>,
}

/// Returns `true` if `ace` grants read or write access to a principal that
/// is "everyone-ish" from an AD share-audit perspective: `Everyone`,
/// `Authenticated Users`, `BUILTIN\Users`, `Domain Users`, or
/// `Domain Computers`.
///
/// Any other principal, or a grant of neither read nor write (e.g. deny
/// entries, or audit-only entries), is not excessive.
///
/// # Examples
///
/// ```
/// use nasa_core::{is_excessive_privilege, AceEntry, AcePermissions, AcePrincipal};
///
/// let ace = AceEntry {
///     principal: AcePrincipal::Everyone,
///     permissions: AcePermissions { read: true, write: false, full_control: false },
/// };
/// assert!(is_excessive_privilege(&ace));
/// ```
pub fn is_excessive_privilege(ace: &AceEntry) -> bool {
    let is_broad_principal = matches!(
        ace.principal,
        AcePrincipal::Everyone
            | AcePrincipal::AuthenticatedUsers
            | AcePrincipal::BuiltinUsers
            | AcePrincipal::DomainUsers
            | AcePrincipal::DomainComputers
    );
    is_broad_principal && (ace.permissions.grants_read() || ace.permissions.grants_write())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ace(principal: AcePrincipal, permissions: AcePermissions) -> AceEntry {
        AceEntry {
            principal,
            permissions,
        }
    }

    fn read_only() -> AcePermissions {
        AcePermissions {
            read: true,
            write: false,
            full_control: false,
        }
    }

    fn write_only() -> AcePermissions {
        AcePermissions {
            read: false,
            write: true,
            full_control: false,
        }
    }

    #[test]
    fn everyone_with_read_is_excessive() {
        assert!(is_excessive_privilege(&ace(
            AcePrincipal::Everyone,
            read_only()
        )));
    }

    #[test]
    fn authenticated_users_with_write_is_excessive() {
        assert!(is_excessive_privilege(&ace(
            AcePrincipal::AuthenticatedUsers,
            write_only()
        )));
    }

    #[test]
    fn builtin_users_with_read_is_excessive() {
        assert!(is_excessive_privilege(&ace(
            AcePrincipal::BuiltinUsers,
            read_only()
        )));
    }

    #[test]
    fn domain_users_with_write_is_excessive() {
        assert!(is_excessive_privilege(&ace(
            AcePrincipal::DomainUsers,
            write_only()
        )));
    }

    #[test]
    fn domain_computers_with_read_is_excessive() {
        assert!(is_excessive_privilege(&ace(
            AcePrincipal::DomainComputers,
            read_only()
        )));
    }

    #[test]
    fn full_control_counts_as_both_read_and_write() {
        let full = AcePermissions {
            read: false,
            write: false,
            full_control: true,
        };
        assert!(is_excessive_privilege(&ace(AcePrincipal::Everyone, full)));
    }

    #[test]
    fn specific_named_principal_is_never_excessive() {
        let ace = ace(
            AcePrincipal::Other(r"CORP\svc-backup".to_string()),
            AcePermissions {
                read: true,
                write: true,
                full_control: true,
            },
        );
        assert!(!is_excessive_privilege(&ace));
    }

    #[test]
    fn broad_principal_with_no_grants_is_not_excessive() {
        let ace = ace(AcePrincipal::Everyone, AcePermissions::default());
        assert!(!is_excessive_privilege(&ace));
    }
}
