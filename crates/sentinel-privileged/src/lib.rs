//! Minimal privileged helper for Sentinel-RS.
//!
//! Encapsulates operations requiring Linux capabilities (CAP_BPF, CAP_NET_ADMIN, CAP_KILL):
//! - Atomic nftables batch transactions inside `inet sentinel`
//! - Safe pidfd process signaling
//! - eBPF map & program lifecycle management
//!
//! Exposes a local Unix Domain Socket at `/run/sentinel/privileged.sock` with SO_PEERCRED authentication.

pub mod client;
pub mod server;

use serde::{Deserialize, Serialize};

/// Default NFQUEUE fail-safe behaviour: the queue is bypassed when the
/// userspace daemon is unavailable (fail-open, desktop-friendly).
fn default_use_bypass() -> bool {
    true
}

/// Strongly typed firewall operations handled securely by the privileged helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallOperation {
    /// Configure base Sentinel holding rules and NFQUEUE hooks.
    SetupHolding { use_bypass: bool },
    /// Apply an isolation tier with trusted SSH IPs and optional selective policy.
    ///
    /// `use_bypass` selects the NFQUEUE fail-safe behaviour: `true` keeps the
    /// queue bypassed when the userspace daemon is down (fail-open), `false`
    /// drops the traffic instead (fail-closed). The field defaults to `true` so
    /// that an older daemon talking to a newer helper keeps working.
    ApplyIsolation {
        tier: String,
        trusted_ssh_ips: Vec<String>,
        blocked_ips: Vec<String>,
        blocked_ports: Vec<u16>,
        #[serde(default = "default_use_bypass")]
        use_bypass: bool,
    },
    /// Block a specific destination IP address.
    BlockIp { ip: String },
    /// Clean up Sentinel rules by deleting table inet sentinel.
    CleanupRules,
    /// Arm an anti-lockout timer inside the privileged helper (or rollback if expired).
    ArmAntiLockout {
        timeout_secs: u64,
        trusted_ssh_ips: Vec<String>,
    },
    /// Disarm the anti-lockout timer (operator confirmed).
    ConfirmAntiLockout,
    /// Rollback isolation to Tier::None immediately.
    Rollback,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PrivilegedOp {
    /// Strongly-typed firewall operations executed safely by the privileged helper.
    Firewall(FirewallOperation),
    /// Safe pidfd signaling of a process instance with anti-PID-reuse verification.
    ///
    /// Security note: `expected_start_time` and/or `expected_exe` are MANDATORY.
    /// The helper rejects the request when neither anchor is supplied, because an
    /// unverified signal could be delivered to a recycled PID.
    SignalProcess {
        pid: u32,
        signal: i32,
        expected_start_time: Option<u64>,
        expected_exe: Option<String>,
    },
    /// Health ping.
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PrivilegedResult {
    Ok(serde_json::Value),
    Error { code: String, message: String },
}
