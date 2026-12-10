use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// A single AD-discovered computer, before share enumeration has run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerInfo {
    /// NetBIOS or short hostname (e.g. `FILESRV01`).
    pub hostname: String,
    /// Fully-qualified DNS name, if resolved (e.g. `filesrv01.corp.local`).
    pub dns_name: Option<String>,
    /// Operating system string from AD, if available.
    pub operating_system: Option<String>,
}

/// A scan target: either a raw hostname/IP pulled from a target-list file,
/// or a computer resolved via AD discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Hostname or IP address string to connect to.
    pub host: String,
    /// Resolved IP address, if known ahead of the SMB connection attempt.
    pub ip: Option<IpAddr>,
    /// AD metadata for this target, if it came from AD discovery rather
    /// than a plain target-list file.
    pub computer_info: Option<ComputerInfo>,
}

impl Target {
    /// Builds a [`Target`] from a bare host string (hostname or IP),
    /// as used by the target-list-file fallback path.
    pub fn from_host(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            ip: None,
            computer_info: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Target;

    #[test]
    fn from_host_sets_only_the_host_field() {
        let target = Target::from_host("filesrv01.corp.local");
        assert_eq!(target.host, "filesrv01.corp.local");
        assert!(target.ip.is_none());
        assert!(target.computer_info.is_none());
    }
}
