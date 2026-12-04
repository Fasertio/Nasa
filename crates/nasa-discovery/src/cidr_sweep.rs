use std::net::IpAddr;
use std::str::FromStr;

use ipnetwork::IpNetwork;
use nasa_core::ComputerInfo;

use crate::error::DiscoveryError;

/// Ranges larger than this many candidate addresses are rejected unless
/// `allow_large_sweep` is set. A `/16` (65536 addresses) is the largest
/// range allowed by default; anything bigger risks an accidental
/// self-inflicted denial-of-service and will light up IDS sensors.
const DEFAULT_MAX_ADDRESSES: u64 = 65_536;

/// Enumerates every usable host address in `cidr` and returns each as a
/// [`ComputerInfo`] with the IP (as a string) standing in for the
/// hostname: these hosts have no AD or DNS data to attach.
///
/// For IPv4 ranges with a prefix length shorter than 31, the network and
/// broadcast addresses are excluded (they are never valid host
/// addresses). `/31` and `/32` ranges are returned as-is (point-to-point
/// links and single hosts have no network/broadcast addresses to
/// exclude).
///
/// IPv6 ranges are rejected outright: enumerating them is not
/// implemented, so returning a (likely truncated or wrong) result would
/// be silently misleading.
///
/// # Errors
/// - [`DiscoveryError::CidrParse`] if `cidr` is not a valid CIDR string.
/// - [`DiscoveryError::CidrIpv6Unsupported`] if `cidr` is an IPv6 range.
/// - [`DiscoveryError::CidrTooLarge`] if the range has more than 65536
///   candidate addresses and `allow_large_sweep` is `false`.
pub fn hosts_from_cidr(
    cidr: &str,
    allow_large_sweep: bool,
) -> Result<Vec<ComputerInfo>, DiscoveryError> {
    let network = IpNetwork::from_str(cidr).map_err(|source| DiscoveryError::CidrParse {
        input: cidr.to_string(),
        source,
    })?;

    let network = match network {
        IpNetwork::V4(network) => network,
        IpNetwork::V6(_) => {
            return Err(DiscoveryError::CidrIpv6Unsupported {
                input: cidr.to_string(),
            })
        }
    };

    let size = u64::from(network.size());
    if size > DEFAULT_MAX_ADDRESSES && !allow_large_sweep {
        return Err(DiscoveryError::CidrTooLarge {
            input: cidr.to_string(),
            size,
        });
    }

    let exclude_network_and_broadcast = network.prefix() < 31;
    let network_addr = network.network();
    let broadcast_addr = network.broadcast();

    let hosts = network
        .iter()
        .filter(|addr| {
            if !exclude_network_and_broadcast {
                return true;
            }
            *addr != network_addr && *addr != broadcast_addr
        })
        .map(|addr| ComputerInfo {
            hostname: IpAddr::V4(addr).to_string(),
            dns_name: None,
            operating_system: None,
        })
        .collect();

    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slash_30_excludes_network_and_broadcast() {
        // 10.0.0.0/30 -> .0 network, .1/.2 hosts, .3 broadcast.
        let hosts = hosts_from_cidr("10.0.0.0/30", false).expect("valid /30 must parse");
        assert_eq!(
            hosts
                .iter()
                .map(|h| h.hostname.as_str())
                .collect::<Vec<_>>(),
            vec!["10.0.0.1", "10.0.0.2"]
        );
    }

    #[test]
    fn slash_29_excludes_network_and_broadcast() {
        // 10.0.0.0/29 -> .0 network, .1-.6 hosts, .7 broadcast.
        let hosts = hosts_from_cidr("10.0.0.0/29", false).expect("valid /29 must parse");
        assert_eq!(hosts.len(), 6);
        assert!(hosts.iter().all(|h| h.hostname != "10.0.0.0"));
        assert!(hosts.iter().all(|h| h.hostname != "10.0.0.7"));
    }

    #[test]
    fn slash_31_has_no_network_or_broadcast_to_exclude() {
        let hosts = hosts_from_cidr("10.0.0.0/31", false).expect("valid /31 must parse");
        assert_eq!(
            hosts
                .iter()
                .map(|h| h.hostname.as_str())
                .collect::<Vec<_>>(),
            vec!["10.0.0.0", "10.0.0.1"]
        );
    }

    #[test]
    fn slash_32_is_a_single_host() {
        let hosts = hosts_from_cidr("10.0.0.5/32", false).expect("valid /32 must parse");
        assert_eq!(
            hosts
                .iter()
                .map(|h| h.hostname.as_str())
                .collect::<Vec<_>>(),
            vec!["10.0.0.5"]
        );
    }

    #[test]
    fn larger_than_slash_16_is_rejected_by_default() {
        let err = hosts_from_cidr("10.0.0.0/8", false).expect_err("/8 must be rejected");
        assert!(matches!(err, DiscoveryError::CidrTooLarge { .. }));
        assert!(err.to_string().contains("--allow-large-sweep"));
    }

    #[test]
    fn larger_than_slash_16_is_accepted_with_override() {
        // /15 is one bit larger than the /16 cap; don't actually enumerate
        // it in a test, just confirm it isn't rejected outright. Use a
        // /17 instead so the test runs fast while still exceeding /16.
        let hosts = hosts_from_cidr("10.0.0.0/15", true).expect("override must lift the cap");
        assert_eq!(hosts.len(), 131_070);
    }

    #[test]
    fn exactly_slash_16_is_not_rejected() {
        // A /16 has exactly 65536 addresses (65534 usable hosts), which
        // is the cap boundary, not over it.
        let hosts = hosts_from_cidr("10.0.0.0/16", false).expect("/16 is within the cap");
        assert_eq!(hosts.len(), 65_534);
    }

    #[test]
    fn malformed_cidr_produces_a_clear_error() {
        let err = hosts_from_cidr("not-a-cidr", false).expect_err("malformed input must error");
        assert!(matches!(err, DiscoveryError::CidrParse { .. }));
        assert!(err.to_string().contains("not-a-cidr"));
    }

    #[test]
    fn ipv6_is_explicitly_rejected() {
        let err = hosts_from_cidr("2001:db8::/120", false).expect_err("IPv6 must be rejected");
        assert!(matches!(err, DiscoveryError::CidrIpv6Unsupported { .. }));
    }
}
