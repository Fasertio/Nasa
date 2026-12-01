use std::sync::Arc;
use std::time::Duration;

use nasa_core::ComputerInfo;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

/// SMB ports probed, in order, to decide whether a host is reachable.
const SMB_PORTS: [u16; 2] = [445, 139];

/// How long to wait for a single TCP connect attempt before giving up on
/// that port.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Probes each host's SMB ports and returns only the ones that accepted a
/// TCP connection within a short timeout.
///
/// Up to `threads` hosts are probed concurrently (bounded by a semaphore);
/// `threads == 0` is treated as `1` so the scan still makes progress.
/// Input order is not preserved.
pub async fn filter_reachable(hosts: Vec<ComputerInfo>, threads: usize) -> Vec<ComputerInfo> {
    let semaphore = Arc::new(Semaphore::new(threads.max(1)));
    let mut tasks = JoinSet::new();

    for host in hosts {
        let semaphore = Arc::clone(&semaphore);
        tasks.spawn(async move {
            // SAFETY-equivalent invariant: the semaphore is never closed, so
            // `acquire_owned` only fails if that invariant is violated; in
            // that case it's safer to skip the host than to panic.
            let Ok(_permit) = semaphore.acquire_owned().await else {
                return None;
            };
            let reachable = {
                let address = host.dns_name.as_deref().unwrap_or(&host.hostname);
                probe_any_port(address, &SMB_PORTS, CONNECT_TIMEOUT).await
            };
            reachable.then_some(host)
        });
    }

    let mut reachable = Vec::new();
    while let Some(result) = tasks.join_next().await {
        if let Ok(Some(host)) = result {
            reachable.push(host);
        }
    }
    reachable
}

/// Returns `true` if a TCP connect to `address` succeeds on any of `ports`
/// within `connect_timeout`, trying each port in order.
async fn probe_any_port(address: &str, ports: &[u16], connect_timeout: Duration) -> bool {
    for port in ports {
        let target = format!("{address}:{port}");
        if is_port_open(&target, connect_timeout).await {
            return true;
        }
    }
    false
}

/// Returns `true` if a TCP connect to `target` (a `host:port` string)
/// completes within `connect_timeout`.
async fn is_port_open(target: &str, connect_timeout: Duration) -> bool {
    matches!(
        timeout(connect_timeout, TcpStream::connect(target)).await,
        Ok(Ok(_))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn host_at(dns_name: &str) -> ComputerInfo {
        ComputerInfo {
            hostname: "ignored-when-dns-name-is-set".to_string(),
            dns_name: Some(dns_name.to_string()),
            operating_system: None,
        }
    }

    #[tokio::test]
    async fn probe_any_port_true_when_a_port_is_listening() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("binding a local ephemeral port must succeed");
        let port = listener
            .local_addr()
            .expect("bound listener must have a local address")
            .port();
        // Keep the listener alive for the duration of the probe.
        let _accept_guard = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let open = probe_any_port("127.0.0.1", &[port], Duration::from_millis(500)).await;
        assert!(open);
    }

    #[tokio::test]
    async fn probe_any_port_false_when_nothing_listens() {
        // Port 0 can never be connected to; this exercises the "every port
        // fails" path deterministically without relying on a free port
        // staying free.
        let open = probe_any_port("127.0.0.1", &[0], Duration::from_millis(200)).await;
        assert!(!open);
    }

    #[tokio::test]
    async fn filter_reachable_on_empty_input_returns_empty() {
        let result = filter_reachable(Vec::new(), 20).await;
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn filter_reachable_treats_zero_threads_as_one() {
        // Regression guard: Semaphore::new(0) would deadlock every task
        // waiting on acquire_owned(); threads=0 must still make progress.
        let hosts = vec![host_at("127.0.0.1")];
        let result = filter_reachable(hosts, 0).await;
        // 445/139 are very unlikely to be open on a CI loopback, so we only
        // assert the call completes (doesn't hang) and yields a plain Vec.
        assert!(result.len() <= 1);
    }
}
