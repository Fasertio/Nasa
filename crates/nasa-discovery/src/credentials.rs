/// How to authenticate the LDAP bind used for AD computer discovery.
///
/// This is also the credential type later consumed by `nasa-smb` for
/// the SMB connections themselves, so it is defined here where auth is
/// first chosen rather than duplicated downstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credentials {
    /// Use the identity of the current (Windows) logon session.
    ///
    /// # Known gap
    /// This currently performs an anonymous LDAP simple bind rather than a
    /// true SSPI/Kerberos bind under the caller's session token. Wiring up
    /// `sspi`/`gssapi` so this variant reuses the real session is left to a
    /// later integration card; LDAPS and Kerberos auth are out of scope here.
    CurrentSession,
    /// Bind with an explicit domain, username and password via LDAP simple
    /// bind (sent in cleartext unless the transport is itself encrypted).
    Explicit {
        /// NetBIOS or DNS domain name, used to build the bind principal
        /// (`username@domain`).
        domain: String,
        /// sAMAccountName (or UPN local part) of the account to bind as.
        username: String,
        /// Cleartext password for the simple bind.
        password: String,
    },
}

#[cfg(test)]
mod tests {
    use super::Credentials;

    #[test]
    fn current_session_variant_has_no_fields() {
        assert_eq!(Credentials::CurrentSession, Credentials::CurrentSession);
    }

    #[test]
    fn explicit_variant_holds_domain_username_password() {
        let creds = Credentials::Explicit {
            domain: "corp.local".to_string(),
            username: "svc-scan".to_string(),
            password: "hunter2".to_string(),
        };

        match creds {
            Credentials::Explicit {
                domain,
                username,
                password,
            } => {
                assert_eq!(domain, "corp.local");
                assert_eq!(username, "svc-scan");
                assert_eq!(password, "hunter2");
            }
            Credentials::CurrentSession => unreachable!("constructed as Explicit"),
        }
    }
}
