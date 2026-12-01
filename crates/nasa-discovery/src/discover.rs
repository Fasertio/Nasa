use ldap3::{Ldap, LdapConnAsync, Scope, SearchEntry};
use nasa_core::ComputerInfo;

use crate::credentials::Credentials;
use crate::error::DiscoveryError;

/// Attributes requested for each AD `computer` object.
const COMPUTER_ATTRS: [&str; 3] = ["dNSHostName", "operatingSystem", "name"];

/// Wraps an `ldap3::LdapError` into a [`DiscoveryError::Ldap`] naming
/// `server`, boxing the source as `DiscoveryError` requires.
fn ldap_error(server: &str, source: ldap3::LdapError) -> DiscoveryError {
    DiscoveryError::Ldap {
        server: server.to_string(),
        source: Box::new(source),
    }
}

/// Discovers AD computer objects under `domain` via an LDAP query against
/// `dc` (or `domain` itself, if `dc` is `None`), authenticating with
/// `creds`.
///
/// Queries `(objectClass=computer)` over the subtree rooted at the base DN
/// derived from `domain` (e.g. `corp.local` -> `dc=corp,dc=local`), and
/// returns one [`ComputerInfo`] per entry that has a resolvable name.
///
/// # Known gaps
/// - No DNS SRV lookup for the DC: pass `dc` explicitly on multi-DC domains.
/// - No LDAPS/TLS or Kerberos/GSSAPI bind; see [`Credentials`] docs.
///
/// # Errors
/// Returns [`DiscoveryError::Ldap`] naming the targeted server if the
/// connection, bind, or search fails.
pub async fn discover(
    domain: &str,
    dc: Option<&str>,
    creds: &Credentials,
) -> Result<Vec<ComputerInfo>, DiscoveryError> {
    let server = dc.unwrap_or(domain);
    let url = format!("ldap://{server}");

    let (conn, mut ldap) = LdapConnAsync::new(&url)
        .await
        .map_err(|source| ldap_error(server, source))?;
    ldap3::drive!(conn);

    bind(&mut ldap, creds, server).await?;

    let base_dn = domain_to_base_dn(domain);
    let (entries, _res) = ldap
        .search(
            &base_dn,
            Scope::Subtree,
            "(objectClass=computer)",
            COMPUTER_ATTRS.to_vec(),
        )
        .await
        .map_err(|source| ldap_error(server, source))?
        .success()
        .map_err(|source| ldap_error(server, source))?;

    let computers = entries
        .into_iter()
        .filter_map(|entry| computer_from_entry(SearchEntry::construct(entry)))
        .collect();

    // Best-effort unbind: discovery already has its results, so a failure
    // here isn't worth surfacing to the caller.
    let _ = ldap.unbind().await;

    Ok(computers)
}

/// Performs the LDAP simple bind for `creds` and confirms the server
/// accepted it.
async fn bind(ldap: &mut Ldap, creds: &Credentials, server: &str) -> Result<(), DiscoveryError> {
    let bind_result = match creds {
        Credentials::CurrentSession => ldap.simple_bind("", "").await,
        Credentials::Explicit {
            domain,
            username,
            password,
        } => {
            let principal = format!("{username}@{domain}");
            ldap.simple_bind(&principal, password).await
        }
    };

    bind_result
        .map_err(|source| ldap_error(server, source))?
        .success()
        .map_err(|source| ldap_error(server, source))?;
    Ok(())
}

/// Converts a DNS domain name into an LDAP base DN, e.g. `corp.local` ->
/// `dc=corp,dc=local`.
fn domain_to_base_dn(domain: &str) -> String {
    domain
        .split('.')
        .filter(|label| !label.is_empty())
        .map(|label| format!("dc={label}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Builds a [`ComputerInfo`] from a resolved LDAP entry, preferring the
/// short hostname parsed out of `dNSHostName` and falling back to the
/// `name` attribute. Returns `None` if neither attribute is present, since
/// such an entry can't be turned into a scan target.
fn computer_from_entry(entry: SearchEntry) -> Option<ComputerInfo> {
    let dns_name = first_attr(&entry, "dNSHostName");
    let operating_system = first_attr(&entry, "operatingSystem");
    let name = first_attr(&entry, "name");

    let hostname = dns_name
        .as_deref()
        .and_then(|dns| dns.split('.').next())
        .map(str::to_string)
        .or(name)?;

    Some(ComputerInfo {
        hostname,
        dns_name,
        operating_system,
    })
}

/// Returns the first value of a multi-valued LDAP attribute, if present.
fn first_attr(entry: &SearchEntry, key: &str) -> Option<String> {
    entry
        .attrs
        .get(key)
        .and_then(|values| values.first())
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn entry_with(attrs: &[(&str, &str)]) -> SearchEntry {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        for (key, value) in attrs {
            map.insert((*key).to_string(), vec![(*value).to_string()]);
        }
        SearchEntry {
            dn: "cn=unused,dc=corp,dc=local".to_string(),
            attrs: map,
            bin_attrs: HashMap::new(),
        }
    }

    #[test]
    fn domain_to_base_dn_builds_one_dc_component_per_label() {
        assert_eq!(domain_to_base_dn("corp.local"), "dc=corp,dc=local");
        assert_eq!(
            domain_to_base_dn("eng.corp.example.com"),
            "dc=eng,dc=corp,dc=example,dc=com"
        );
    }

    #[test]
    fn computer_from_entry_prefers_short_name_from_dns_hostname() {
        let entry = entry_with(&[
            ("dNSHostName", "filesrv01.corp.local"),
            ("operatingSystem", "Windows Server 2022"),
            ("name", "FILESRV01-LEGACY-NAME"),
        ]);
        let computer = computer_from_entry(entry).expect("entry has a usable name");
        assert_eq!(computer.hostname, "filesrv01");
        assert_eq!(computer.dns_name.as_deref(), Some("filesrv01.corp.local"));
        assert_eq!(
            computer.operating_system.as_deref(),
            Some("Windows Server 2022")
        );
    }

    #[test]
    fn computer_from_entry_falls_back_to_name_without_dns_hostname() {
        let entry = entry_with(&[("name", "FILESRV02")]);
        let computer = computer_from_entry(entry).expect("entry has a usable name");
        assert_eq!(computer.hostname, "FILESRV02");
        assert!(computer.dns_name.is_none());
    }

    #[test]
    fn computer_from_entry_none_without_any_name_attribute() {
        let entry = entry_with(&[("operatingSystem", "Windows Server 2022")]);
        assert!(computer_from_entry(entry).is_none());
    }
}
