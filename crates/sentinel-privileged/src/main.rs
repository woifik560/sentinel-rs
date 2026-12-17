//! Minimal privileged helper daemon for Sentinel-RS.
//! Runs with bounded capabilities (CAP_NET_ADMIN, CAP_KILL, CAP_BPF)
//! and executes strictly verified system operations over /run/sentinel/privileged.sock.

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use tracing::{error, info, warn};

use sentinel_privileged::server::{PeerIdentity, PrivilegedExecutor};
use sentinel_privileged::{PrivilegedOp, PrivilegedResult};

const MAX_PAYLOAD_BYTES: u64 = 65536;
const MAX_CONCURRENT_CLIENTS: usize = 16;
/// Maximum time a client may take to send a complete request.
///
/// Without this, a client that connects and never sends a newline holds its
/// concurrency permit forever, and 16 such connections starve the helper.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_target(false).init();

    info!("Starting Sentinel Privileged Helper daemon (sentinel-privileged)...");

    // Check and recover leftover or expired anti-lockout state from a previous run/crash
    PrivilegedExecutor::check_and_recover_lockout_state();

    let socket_path = sentinel_privileged::client::privileged_socket_path();
    if let Some(parent) = socket_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let _ = tokio::fs::remove_file(&socket_path).await;

    let listener = UnixListener::bind(&socket_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sentinel_user = nix::unistd::User::from_name("sentinel").ok().flatten();
        let mode = if sentinel_user.is_some() {
            0o660
        } else {
            0o600
        };
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(mode)).map_err(
            |e| {
                anyhow::anyhow!(
                    "CRITICAL: Failed to enforce socket permissions on {}: {}",
                    socket_path.display(),
                    e
                )
            },
        )?;
        if let Some(user) = sentinel_user {
            nix::unistd::chown(
                &socket_path,
                Some(nix::unistd::Uid::from_raw(0)),
                Some(user.gid),
            )
            .map_err(|e| {
                anyhow::anyhow!(
                    "CRITICAL: Failed to set group ownership on {}: {}",
                    socket_path.display(),
                    e
                )
            })?;
        }
    }

    info!("Privileged helper listening on {}", socket_path.display());

    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
    let shutdown_socket_path = socket_path.clone();

    tokio::select! {
        res = run_server(listener, semaphore) => {
            if let Err(e) = res {
                error!("Privileged server terminated with error: {}", e);
            }
        }
        _ = tokio::signal::ctrl_c() => {
            info!("Received shutdown signal (Ctrl+C), cleaning up privileged socket...");
        }
    }

    let _ = tokio::fs::remove_file(&shutdown_socket_path).await;
    info!("Privileged helper stopped cleanly.");
    Ok(())
}

/// Resolves the identity of the connecting peer from its socket credentials.
///
/// Returns `None` when the peer is not authorised, or when the credentials
/// cannot be read. `SO_PEERCRED` is Unix-only: on any other platform every
/// client is refused rather than trusted implicitly.
#[cfg(unix)]
fn resolve_peer_identity(
    stream: &tokio::net::UnixStream,
    sentinel_uid: Option<u32>,
) -> Option<PeerIdentity> {
    match getsockopt(stream, PeerCredentials) {
        Ok(creds) => {
            let uid = creds.uid();
            let peer = PeerIdentity::from_uid(uid, sentinel_uid);
            if !peer.is_root && !peer.is_sentinel_service {
                warn!(
                    "SECURITY: Rejecting unauthorized connection to privileged socket (UID: {}, expected root or sentinel)",
                    uid
                );
                return None;
            }
            Some(peer)
        }
        Err(e) => {
            warn!(
                "Failed to query peer credentials: {}. Rejecting connection.",
                e
            );
            None
        }
    }
}

#[cfg(not(unix))]
fn resolve_peer_identity(
    _stream: &tokio::net::UnixStream,
    _sentinel_uid: Option<u32>,
) -> Option<PeerIdentity> {
    warn!(
        "SECURITY: peer credential checks are unavailable on this platform. Rejecting connection."
    );
    None
}

async fn run_server(listener: UnixListener, semaphore: Arc<Semaphore>) -> anyhow::Result<()> {
    // Resolve the unprivileged service account once: it is the only non-root UID
    // allowed to drive firewall operations through the helper.
    let sentinel_uid = std::env::var("SENTINEL_SERVICE_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .or_else(|| {
            nix::unistd::User::from_name("sentinel")
                .ok()
                .flatten()
                .map(|u| u.uid.as_raw())
        });

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                // Verify peer credentials: root (UID 0) or sentinel service account allowed
                let peer = match resolve_peer_identity(&stream, sentinel_uid) {
                    Some(p) => p,
                    None => continue,
                };

                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        warn!(
                            "Privileged helper saturated: max connections ({}) reached. Rejecting.",
                            MAX_CONCURRENT_CLIENTS
                        );
                        let (_, mut writer) = stream.into_split();
                        let res = PrivilegedResult::Error {
                            code: "EBUSY".into(),
                            message: "Privileged helper connection limit exceeded".into(),
                        };
                        if let Ok(json) = serde_json::to_string(&res) {
                            let _ = writer.write_all(json.as_bytes()).await;
                            let _ = writer.write_all(b"\n").await;
                        }
                        continue;
                    }
                };

                tokio::spawn(async move {
                    let _permit = permit;
                    let (reader, mut writer) = stream.into_split();
                    let mut limited_reader = BufReader::new(reader.take(MAX_PAYLOAD_BYTES + 1));
                    let mut buf = Vec::new();

                    // Bound how long a client may hold the connection open. Without
                    // this a client that never sends a newline keeps its permit
                    // forever and starves the helper.
                    let read_result = tokio::time::timeout(
                        REQUEST_TIMEOUT,
                        limited_reader.read_until(b'\n', &mut buf),
                    )
                    .await;

                    match read_result {
                        Err(_) => {
                            let res = PrivilegedResult::Error {
                                code: "ETIMEDOUT".into(),
                                message: "Timed out waiting for the request payload".into(),
                            };
                            if let Ok(json) = serde_json::to_string(&res) {
                                let _ = writer.write_all(json.as_bytes()).await;
                                let _ = writer.write_all(b"\n").await;
                            }
                        }
                        Ok(Ok(n)) => {
                            if n as u64 > MAX_PAYLOAD_BYTES {
                                let res = PrivilegedResult::Error {
                                    code: "EMSGSIZE".into(),
                                    message: format!(
                                        "Payload exceeds maximum allowed size of {} bytes",
                                        MAX_PAYLOAD_BYTES
                                    ),
                                };
                                if let Ok(json) = serde_json::to_string(&res) {
                                    let _ = writer.write_all(json.as_bytes()).await;
                                    let _ = writer.write_all(b"\n").await;
                                }
                                return;
                            }

                            if n == 0 || !buf.ends_with(b"\n") {
                                let res = PrivilegedResult::Error {
                                    code: "EINVAL".into(),
                                    message: "Malformed or truncated request".into(),
                                };
                                if let Ok(json) = serde_json::to_string(&res) {
                                    let _ = writer.write_all(json.as_bytes()).await;
                                    let _ = writer.write_all(b"\n").await;
                                }
                                return;
                            }

                            let line = match std::str::from_utf8(&buf[..buf.len() - 1]) {
                                Ok(s) => s.trim(),
                                Err(_) => {
                                    let res = PrivilegedResult::Error {
                                        code: "EINVAL".into(),
                                        message: "Invalid UTF-8 payload".into(),
                                    };
                                    if let Ok(json) = serde_json::to_string(&res) {
                                        let _ = writer.write_all(json.as_bytes()).await;
                                        let _ = writer.write_all(b"\n").await;
                                    }
                                    return;
                                }
                            };

                            let result = match serde_json::from_str::<PrivilegedOp>(line) {
                                Ok(op) => PrivilegedExecutor::dispatch(op, peer),
                                Err(e) => {
                                    // Do not reflect the parser error back to the client:
                                    // it can echo attacker-controlled variant names.
                                    warn!("Malformed privileged command received: {}", e);
                                    PrivilegedResult::Error {
                                        code: "EINVAL".into(),
                                        message: "Malformed privileged command".into(),
                                    }
                                }
                            };

                            if let Ok(json) = serde_json::to_string(&result) {
                                let _ = writer.write_all(json.as_bytes()).await;
                                let _ = writer.write_all(b"\n").await;
                            }
                        }
                        Ok(Err(e)) => {
                            warn!("Error reading from privileged client: {}", e);
                        }
                    }
                });
            }
            Err(e) => error!("Error accepting connection on privileged socket: {}", e),
        }
    }
}
