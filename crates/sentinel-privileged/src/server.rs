//! Privileged helper server executing verified system actions.

use super::{FirewallOperation, PrivilegedOp, PrivilegedResult};
use sentinel_common::events::SENTINEL_NFQUEUE_NUM;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::{info, warn};

static WATCHDOG_GENERATION: AtomicU64 = AtomicU64::new(0);

/// The only nftables family/name pair the helper is ever allowed to touch.
const SENTINEL_TABLE_FAMILY: &str = "inet";
const SENTINEL_TABLE_NAME: &str = "sentinel";

/// nft keywords that introduce a table/chain/rule/set reference, together with
/// the token offset at which the family and name appear.
///
/// `add table inet sentinel` -> ("table", 2, 3)
/// `flush chain inet filter input` -> ("chain", 2, 3)
/// `add rule inet sentinel output ...` -> ("rule", 2, 3)
/// `add set inet sentinel blocked_v4` -> ("set", 2, 3)
/// `add element inet sentinel blocked_v4 { ... }` -> ("element", 2, 3)
const REFERENCE_KEYWORDS: [(&str, usize); 5] = [
    ("table", 2),
    ("chain", 2),
    ("rule", 2),
    ("set", 2),
    ("element", 2),
];

/// Splits an nft script into top-level statements, keeping `{ ... }` blocks attached
/// to the statement that opens them.
fn nft_statements(script: &str) -> Vec<String> {
    let mut statements = Vec::new();
    let mut current = String::new();
    let mut depth: i32 = 0;

    for ch in script.chars() {
        match ch {
            '{' => {
                depth += 1;
                current.push(ch);
            }
            '}' => {
                depth -= 1;
                current.push(ch);
            }
            ';' | '\n' if depth == 0 => {
                let trimmed = current.trim().to_string();
                if !trimmed.is_empty() {
                    statements.push(trimmed);
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }

    let trimmed = current.trim().to_string();
    if !trimmed.is_empty() {
        statements.push(trimmed);
    }

    statements
        .into_iter()
        .filter(|s| !s.starts_with('#'))
        .collect()
}

/// Validates that an nft script only manipulates the Sentinel-owned table.
///
/// This is a defence-in-depth layer: scripts reaching this function are built by
/// the strongly typed `FirewallOperation` handlers in this crate. The check exists
/// so that a future bug (or a compromised caller) cannot turn the helper into a
/// general-purpose "run any nft script as root" primitive.
///
/// Rejects:
/// - `flush ruleset` (in any whitespace spelling)
/// - `include "..."` (nft's file-include directive, whose contents are never checked)
/// - any reference to a table/chain/rule/set outside `inet sentinel`
fn validate_nft_script(batch: &str) -> Result<(), String> {
    for statement in nft_statements(batch) {
        // The statement head is everything before an opening brace; the brace body
        // carries chain/set definitions, not table references.
        let head = statement.split('{').next().unwrap_or("").trim();
        let tokens: Vec<&str> = head
            .split(|c: char| c.is_whitespace() || c == ',' || c == '=' || c == ';')
            .filter(|t| !t.is_empty())
            .collect();

        if tokens.is_empty() {
            continue;
        }

        match tokens[0] {
            "include" => {
                return Err(
                    "nft 'include' directive is not permitted in privileged scripts".to_string(),
                );
            }
            "flush" | "destroy" | "delete" | "add" | "insert" | "list" | "create" => {}
            other => {
                return Err(format!(
                    "unsupported nft statement '{}' in privileged script",
                    other
                ));
            }
        }

        // `flush ruleset` destroys the entire host ruleset (UFW, firewalld, ...).
        if tokens.len() > 1 && tokens[1] == "ruleset" {
            return Err("'flush ruleset' is prohibited".to_string());
        }

        // Locate the table reference introduced by this statement, if any.
        let mut reference: Option<(&str, usize)> = None;
        for (keyword, offset) in REFERENCE_KEYWORDS.iter() {
            if tokens.len() > *offset && tokens[1] == *keyword {
                reference = Some((keyword, *offset));
                break;
            }
        }

        if let Some((keyword, offset)) = reference {
            let family = tokens[offset];
            let name = tokens[offset + 1];
            if family != SENTINEL_TABLE_FAMILY || name != SENTINEL_TABLE_NAME {
                return Err(format!(
                    "operation '{}' references foreign object '{} {}'; only '{} {}' is permitted",
                    keyword, family, name, SENTINEL_TABLE_FAMILY, SENTINEL_TABLE_NAME
                ));
            }
        }
    }

    Ok(())
}

/// Directory holding the privileged helper's own state (currently the
/// anti-lockout state file).
///
/// It is a dedicated sub-directory of the helper's runtime directory, created
/// and owned by root, because the content of the state file decides whether
/// network isolation is rolled back to accept-all. `SENTINEL_STATE_DIR` exists
/// so that the state can be redirected in tests and in non-standard deployments.
const DEFAULT_STATE_DIR: &str = "/run/sentinel/privileged";

fn state_dir() -> PathBuf {
    PathBuf::from(
        std::env::var("SENTINEL_STATE_DIR").unwrap_or_else(|_| DEFAULT_STATE_DIR.to_string()),
    )
}

fn lockout_state_path() -> PathBuf {
    // The anti-lockout state is a security decision input: whoever can write it can
    // force a rollback of network isolation. It therefore lives in a dedicated,
    // root-owned directory that the unprivileged `sentinel` account cannot reach.
    let state_dir = state_dir();
    if std::fs::create_dir_all(&state_dir).is_ok() {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
        let _ = nix::unistd::chown(
            &state_dir,
            Some(nix::unistd::Uid::from_raw(0)),
            Some(nix::unistd::Gid::from_raw(0)),
        );
        return state_dir.join("isolation_lockout.state");
    }

    // No dedicated directory available: refuse to use a shared/predictable location.
    // Callers treat the missing file as "no pending lockout", so we fail closed
    // by returning a path inside the root-owned directory that does not exist.
    state_dir.join("isolation_lockout.state")
}

/// Persists the anti-lockout state without following symlinks.
///
/// The state file decides whether network isolation is rolled back to
/// accept-all, so it must not be writable — or redirectable — by the
/// unprivileged `sentinel` account.
///
/// The write goes to a fresh temporary file that is then renamed over the
/// target. `rename` replaces the destination atomically and does not follow
/// symlinks, so the resulting file is always one the helper created itself,
/// owned by root, with mode 0600 — even if the directory is writable by
/// another account or the target path was pre-created by someone else.
fn write_lockout_state(path: &Path, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let dir = path.parent().unwrap_or_else(|| Path::new("/tmp"));
    let tmp = dir.join(format!(
        ".isolation_lockout.state.{}.tmp",
        std::process::id()
    ));

    let result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Reads the anti-lockout state, but only from a regular file owned by root
/// with no group/other permissions.
///
/// Returns `None` when the file is missing, malformed, or untrusted. A
/// symlinked or world-writable state file is treated as absent so that it can
/// never be used to force an isolation rollback.
fn read_lockout_state(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    // symlink_metadata does NOT follow symlinks: a symlink here is not a file.
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        warn!(
            "SECURITY: ignoring anti-lockout state at {}: not a regular file",
            path.display()
        );
        return None;
    }
    if meta.uid() != 0 {
        warn!(
            "SECURITY: ignoring anti-lockout state at {}: owned by uid {}, expected root",
            path.display(),
            meta.uid()
        );
        return None;
    }
    if meta.mode() & 0o077 != 0 {
        warn!(
            "SECURITY: ignoring anti-lockout state at {}: permissions {:04o} are too broad",
            path.display(),
            meta.mode() & 0o777
        );
        return None;
    }
    std::fs::read_to_string(path).ok()
}

pub struct PrivilegedExecutor;

/// Identity of the peer that opened the privileged socket.
///
/// Resolved once, at accept time, from SO_PEERCRED. Authorisation decisions are
/// made per operation, not merely per connection.
#[derive(Debug, Clone, Copy)]
pub struct PeerIdentity {
    /// UID of the connecting process.
    pub uid: u32,
    /// True when the peer is root.
    pub is_root: bool,
    /// True when the peer runs as the unprivileged `sentinel` service account.
    pub is_sentinel_service: bool,
}

impl PeerIdentity {
    /// Builds a peer identity from a UID and the configured service UID.
    pub fn from_uid(uid: u32, sentinel_uid: Option<u32>) -> Self {
        Self {
            uid,
            is_root: uid == 0,
            is_sentinel_service: sentinel_uid == Some(uid),
        }
    }
}

impl PrivilegedExecutor {
    /// Validates and executes an nftables batch script.
    ///
    /// SECURITY GUARD: the script is rejected unless every statement manipulates
    /// the Sentinel-owned `inet sentinel` table only. See `validate_nft_script`.
    pub fn execute_nft_batch(batch: &str) -> PrivilegedResult {
        if let Err(reason) = validate_nft_script(batch) {
            warn!("Rejected illegal privileged batch: {}", reason);
            return PrivilegedResult::Error {
                code: "EPERM".into(),
                message: reason,
            };
        }

        let nft_bin = if Path::new("/usr/sbin/nft").exists() {
            "/usr/sbin/nft"
        } else if Path::new("/sbin/nft").exists() {
            "/sbin/nft"
        } else {
            "nft"
        };

        // Step 1: Pre-validate syntax before applying (`nft -c -f -`)
        if let Ok(mut check_child) = Command::new(nft_bin)
            .arg("-c")
            .arg("-f")
            .arg("-")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = check_child.stdin.take() {
                use std::io::Write;
                let _ = stdin.write_all(batch.as_bytes());
            }
            if let Ok(out) = check_child.wait_with_output() {
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr);
                    // Do not reflect raw nft stderr (it can disclose the host's
                    // firewall layout) back to the client. Log it locally instead.
                    warn!("nft syntax validation failed: {}", err.trim());
                    return PrivilegedResult::Error {
                        code: "EBADSYNTAX".into(),
                        message: "nftables script failed syntax validation".into(),
                    };
                }
            }
        }

        let mut child = match Command::new(nft_bin)
            .arg("-f")
            .arg("-")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                return PrivilegedResult::Error {
                    code: "EIO".into(),
                    message: format!("Failed to spawn nft: {}", e),
                };
            }
        };

        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(batch.as_bytes());
        }

        match child.wait_with_output() {
            Ok(out) => {
                if out.status.success() {
                    PrivilegedResult::Ok(serde_json::json!({ "status": "applied" }))
                } else {
                    let err = String::from_utf8_lossy(&out.stderr);
                    warn!("nft batch failed: {}", err.trim());
                    PrivilegedResult::Error {
                        code: "EBADCMD".into(),
                        message: "nftables transaction failed".into(),
                    }
                }
            }
            Err(e) => PrivilegedResult::Error {
                code: "EIO".into(),
                message: e.to_string(),
            },
        }
    }

    /// Builds a verified atomic nftables isolation batch script with strict type and IP validation.
    ///
    /// `use_bypass` controls the NFQUEUE fail-safe behaviour: when `false` the
    /// queue rules omit the `bypass` keyword, so a stopped daemon causes traffic
    /// to be dropped instead of silently accepted (fail-closed).
    pub fn build_isolation_batch(
        tier: &str,
        trusted_ssh_ips: &[String],
        blocked_ips: &[String],
        blocked_ports: &[u16],
        use_bypass: bool,
    ) -> Result<String, (String, String)> {
        let mut parsed_ssh = Vec::new();
        for ip in trusted_ssh_ips {
            let parsed = ip.parse::<IpAddr>().map_err(|e| {
                (
                    "EINVAL".into(),
                    format!("Invalid trusted SSH IP '{}': {}", ip, e),
                )
            })?;
            parsed_ssh.push(parsed);
        }

        let mut parsed_blocked = Vec::new();
        for ip in blocked_ips {
            let parsed = ip.parse::<IpAddr>().map_err(|e| {
                (
                    "EINVAL".into(),
                    format!("Invalid blocked IP '{}': {}", ip, e),
                )
            })?;
            parsed_blocked.push(parsed);
        }

        match tier {
            "None" => {
                let bypass_flag = if use_bypass { " bypass" } else { "" };
                Ok(format!(
                    "add table inet sentinel\n\
                     delete table inet sentinel\n\
                     add table inet sentinel\n\
                     add set inet sentinel blocked_v4 {{ type ipv4_addr; }}\n\
                     add set inet sentinel blocked_v6 {{ type ipv6_addr; }}\n\
                     add chain inet sentinel input {{ type filter hook input priority 0; policy accept; }}\n\
                     add chain inet sentinel output {{ type filter hook output priority 0; policy accept; }}\n\
                     add rule inet sentinel output oif lo accept\n\
                     add rule inet sentinel output ip daddr @blocked_v4 counter drop\n\
                     add rule inet sentinel output ip6 daddr @blocked_v6 counter drop\n\
                     add rule inet sentinel output ct state established,related accept\n\
                     add rule inet sentinel output meta mark & 0xff800000 == 0x5e800000 counter queue num {}{}\n\
                     add rule inet sentinel output ct state new meta mark & 0xff800000 == 0x5e000000 counter queue num {}{}\n",
                    SENTINEL_NFQUEUE_NUM, bypass_flag, SENTINEL_NFQUEUE_NUM, bypass_flag
                ))
            }
            "Selective" => {
                let bypass_flag = if use_bypass { " bypass" } else { "" };
                let mut set_elements = String::new();
                for ip in &parsed_blocked {
                    match ip {
                        IpAddr::V4(v4) => set_elements.push_str(&format!(
                            "add element inet sentinel blocked_v4 {{ {} }}\n",
                            v4
                        )),
                        IpAddr::V6(v6) => set_elements.push_str(&format!(
                            "add element inet sentinel blocked_v6 {{ {} }}\n",
                            v6
                        )),
                    }
                }
                let mut port_rules = String::new();
                for port in blocked_ports {
                    port_rules.push_str(&format!(
                        "add rule inet sentinel output tcp dport {} counter drop\n\
                         add rule inet sentinel output udp dport {} counter drop\n",
                        port, port
                    ));
                }

                Ok(format!(
                    "add table inet sentinel\n\
                     delete table inet sentinel\n\
                     add table inet sentinel\n\
                     add set inet sentinel blocked_v4 {{ type ipv4_addr; }}\n\
                     add set inet sentinel blocked_v6 {{ type ipv6_addr; }}\n\
                     {}\
                     add chain inet sentinel input {{ type filter hook input priority 0; policy accept; }}\n\
                     add chain inet sentinel output {{ type filter hook output priority 0; policy accept; }}\n\
                     add rule inet sentinel output oif lo accept\n\
                     add rule inet sentinel output ip daddr @blocked_v4 counter drop\n\
                     add rule inet sentinel output ip6 daddr @blocked_v6 counter drop\n\
                     {}\
                     add rule inet sentinel output ct state established,related accept\n\
                     add rule inet sentinel output meta mark & 0xff800000 == 0x5e800000 counter queue num {}{}\n\
                     add rule inet sentinel output ct state new meta mark & 0xff800000 == 0x5e000000 counter queue num {}{}\n",
                    set_elements, port_rules, SENTINEL_NFQUEUE_NUM, bypass_flag, SENTINEL_NFQUEUE_NUM, bypass_flag
                ))
            }
            "Restricted" => {
                let mut ssh_accept_rules = String::new();
                for ip in &parsed_ssh {
                    match ip {
                        IpAddr::V4(v4) => {
                            ssh_accept_rules.push_str(&format!(
                                "add rule inet sentinel output ip daddr {} tcp dport 22 accept\n\
                                 add rule inet sentinel output ip daddr {} tcp sport 22 ct state established,related accept\n",
                                v4, v4
                            ));
                        }
                        IpAddr::V6(v6) => {
                            ssh_accept_rules.push_str(&format!(
                                "add rule inet sentinel output ip6 daddr {} tcp dport 22 accept\n\
                                 add rule inet sentinel output ip6 daddr {} tcp sport 22 ct state established,related accept\n",
                                v6, v6
                            ));
                        }
                    }
                }
                Ok(format!(
                    "add table inet sentinel\n\
                     delete table inet sentinel\n\
                     add table inet sentinel\n\
                     add chain inet sentinel input {{ type filter hook input priority 0; policy accept; }}\n\
                     add chain inet sentinel output {{ type filter hook output priority 0; policy drop; }}\n\
                     add rule inet sentinel output oif lo accept\n\
                     add rule inet sentinel output udp dport 53 accept\n\
                     add rule inet sentinel output tcp dport 53 accept\n\
                     add rule inet sentinel output tcp sport 22 ct state established,related accept\n\
                     {}",
                    ssh_accept_rules
                ))
            }
            "FullIsolation" => {
                let mut trusted_rules = String::new();
                for ip in &parsed_ssh {
                    match ip {
                        IpAddr::V4(v4) => {
                            trusted_rules.push_str(&format!(
                                "add rule inet sentinel input ip saddr {} tcp dport 22 accept\n\
                                 add rule inet sentinel output ip daddr {} tcp sport 22 ct state established,related accept\n",
                                v4, v4
                            ));
                        }
                        IpAddr::V6(v6) => {
                            trusted_rules.push_str(&format!(
                                "add rule inet sentinel input ip6 saddr {} tcp dport 22 accept\n\
                                 add rule inet sentinel output ip6 daddr {} tcp sport 22 ct state established,related accept\n",
                                v6, v6
                            ));
                        }
                    }
                }
                Ok(format!(
                    "add table inet sentinel\n\
                     delete table inet sentinel\n\
                     add table inet sentinel\n\
                     add chain inet sentinel input {{ type filter hook input priority 0; policy drop; }}\n\
                     add chain inet sentinel output {{ type filter hook output priority 0; policy drop; }}\n\
                     add rule inet sentinel input iif lo accept\n\
                     add rule inet sentinel output oif lo accept\n\
                     add rule inet sentinel input tcp dport 22 ct state established,related accept\n\
                     add rule inet sentinel output tcp sport 22 ct state established,related accept\n\
                     {}",
                    trusted_rules
                ))
            }
            other => Err((
                "EINVAL".into(),
                format!("Unknown isolation tier '{}'", other),
            )),
        }
    }

    /// Arms the Anti-Lockout safety watchdog timer and persists state to disk.
    pub fn arm_anti_lockout(timeout_secs: u64, trusted_ssh_ips: Vec<String>) -> PrivilegedResult {
        if timeout_secs == 0 {
            return PrivilegedResult::Error {
                code: "EINVAL".into(),
                message: "timeout_secs must be greater than 0".into(),
            };
        }
        let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(_) => 0,
        };
        let expires_at = now + timeout_secs;
        let state_content = serde_json::json!({
            "expires_at": expires_at,
            "trusted_ssh_ips": trusted_ssh_ips,
        });

        let state_path = lockout_state_path();
        if let Err(e) = write_lockout_state(&state_path, &state_content.to_string()) {
            warn!(
                "Failed to persist anti-lockout state to {}: {}",
                state_path.display(),
                e
            );
        }

        let gen = WATCHDOG_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        let dur = std::time::Duration::from_secs(timeout_secs);
        std::thread::Builder::new()
            .name("snt-lockout-watchdog".into())
            .spawn(move || {
                std::thread::sleep(dur);
                if WATCHDOG_GENERATION.load(Ordering::SeqCst) == gen {
                    let path = lockout_state_path();
                    if path.exists() {
                        warn!(
                            "ANTI-LOCKOUT WATCHDOG EXPIRED! Operator failed to confirm within {}s. Rolling back isolation!",
                            timeout_secs
                        );
                        let _ = PrivilegedExecutor::rollback_isolation();
                    }
                }
            })
            .ok();

        PrivilegedResult::Ok(serde_json::json!({ "armed": true, "expires_at": expires_at }))
    }

    /// Confirms network isolation and disarms the Anti-Lockout watchdog timer.
    pub fn confirm_anti_lockout() -> PrivilegedResult {
        WATCHDOG_GENERATION.fetch_add(1, Ordering::SeqCst);
        let path = lockout_state_path();
        let _ = std::fs::remove_file(&path);
        PrivilegedResult::Ok(serde_json::json!({ "confirmed": true }))
    }

    /// Rolls back network isolation to Tier::None and removes state.
    pub fn rollback_isolation() -> PrivilegedResult {
        WATCHDOG_GENERATION.fetch_add(1, Ordering::SeqCst);
        let path = lockout_state_path();
        let _ = std::fs::remove_file(&path);
        match Self::build_isolation_batch("None", &[], &[], &[], true) {
            Ok(batch) => Self::execute_nft_batch(&batch),
            Err((code, message)) => PrivilegedResult::Error { code, message },
        }
    }

    /// Checks for leftover or expired anti-lockout state upon helper startup.
    pub fn check_and_recover_lockout_state() {
        let path = lockout_state_path();
        if !path.exists() {
            return;
        }
        if let Some(data) = read_lockout_state(&path) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&data) {
                if let Some(expires_at) = val.get("expires_at").and_then(|v| v.as_u64()) {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    if now >= expires_at {
                        warn!(
                            "CRASH RECOVERY: Found expired anti-lockout state (expired at {}). Rolling back network isolation immediately!",
                            expires_at
                        );
                        let _ = Self::rollback_isolation();
                    } else {
                        let remaining = expires_at - now;
                        info!(
                            "CRASH RECOVERY: Found active anti-lockout state (remaining: {}s). Resuming watchdog timer.",
                            remaining
                        );
                        let trusted = val
                            .get("trusted_ssh_ips")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let _ = Self::arm_anti_lockout(remaining, trusted);
                    }
                }
            }
        }
    }

    /// Executes a strongly-typed firewall operation.
    pub fn execute_firewall_op(op: FirewallOperation) -> PrivilegedResult {
        match op {
            FirewallOperation::SetupHolding { use_bypass } => {
                let bypass_flag = if use_bypass { " bypass" } else { "" };
                let batch = format!(
                    "add table inet sentinel\n\
                     delete table inet sentinel\n\
                     add table inet sentinel\n\
                     add chain inet sentinel input {{ type filter hook input priority 0; policy accept; }}\n\
                     add chain inet sentinel output {{ type filter hook output priority 0; policy accept; }}\n\
                     add rule inet sentinel output meta mark & 0xff800000 == 0x5e800000 counter queue num {}{}\n\
                     add rule inet sentinel output ct state established,related accept\n\
                     add rule inet sentinel output ct state new meta mark & 0xff800000 == 0x5e000000 counter queue num {}{}\n",
                    SENTINEL_NFQUEUE_NUM, bypass_flag, SENTINEL_NFQUEUE_NUM, bypass_flag
                );
                Self::execute_nft_batch(&batch)
            }
            FirewallOperation::ApplyIsolation {
                tier,
                trusted_ssh_ips,
                blocked_ips,
                blocked_ports,
                use_bypass,
            } => {
                match Self::build_isolation_batch(
                    &tier,
                    &trusted_ssh_ips,
                    &blocked_ips,
                    &blocked_ports,
                    use_bypass,
                ) {
                    Ok(batch) => Self::execute_nft_batch(&batch),
                    Err((code, message)) => PrivilegedResult::Error { code, message },
                }
            }
            FirewallOperation::BlockIp { ip } => {
                let parsed = match ip.parse::<IpAddr>() {
                    Ok(p) => p,
                    Err(e) => {
                        return PrivilegedResult::Error {
                            code: "EINVAL".into(),
                            message: format!("Invalid IP address '{}': {}", ip, e),
                        };
                    }
                };
                let rule = match parsed {
                    IpAddr::V4(v4) => {
                        format!("insert rule inet sentinel output ip daddr {} drop\n", v4)
                    }
                    IpAddr::V6(v6) => {
                        format!("insert rule inet sentinel output ip6 daddr {} drop\n", v6)
                    }
                };
                // `add table` fails with "File exists" when the table is already
                // installed, which aborts the whole atomic transaction and would
                // leave the destination UNBLOCKED. Delete first, then re-create,
                // exactly like the isolation builders do.
                let batch = format!(
                    "delete table inet sentinel\n\
                     add table inet sentinel\n\
                     add chain inet sentinel output {{ type filter hook output priority 0; policy accept; }}\n\
                     {}",
                    rule
                );
                Self::execute_nft_batch(&batch)
            }
            FirewallOperation::CleanupRules => {
                // Report a real failure instead of silently claiming success: a
                // leftover `inet sentinel` table keeps the NFQUEUE hooks installed
                // and keeps intercepting host traffic after the daemon exits.
                let outcome = match Command::new("/usr/sbin/nft")
                    .args(["delete", "table", "inet", "sentinel"])
                    .output()
                {
                    Ok(out) => Some(out),
                    Err(_) => match Command::new("/sbin/nft")
                        .args(["delete", "table", "inet", "sentinel"])
                        .output()
                    {
                        Ok(out) => Some(out),
                        Err(e) => {
                            warn!("Failed to spawn nft for cleanup: {}", e);
                            return PrivilegedResult::Error {
                                code: "EIO".into(),
                                message: "Failed to spawn nft".into(),
                            };
                        }
                    },
                };

                match outcome {
                    Some(out) if out.status.success() => {
                        PrivilegedResult::Ok(serde_json::json!({ "status": "cleaned" }))
                    }
                    Some(out) => {
                        let err = String::from_utf8_lossy(&out.stderr);
                        warn!("Failed to delete table inet sentinel: {}", err.trim());
                        PrivilegedResult::Error {
                            code: "EBADCMD".into(),
                            message: "Failed to remove the Sentinel nftables table".into(),
                        }
                    }
                    None => PrivilegedResult::Error {
                        code: "EIO".into(),
                        message: "Failed to spawn nft".into(),
                    },
                }
            }
            FirewallOperation::ArmAntiLockout {
                timeout_secs,
                trusted_ssh_ips,
            } => Self::arm_anti_lockout(timeout_secs, trusted_ssh_ips),
            FirewallOperation::ConfirmAntiLockout => Self::confirm_anti_lockout(),
            FirewallOperation::Rollback => Self::rollback_isolation(),
        }
    }

    /// Signals a process using pidfd (or kill) after verifying it is not PID 1
    /// and performing anti-PID-reuse checks on start_time and exe identity.
    ///
    /// Fails closed: a signal is only delivered when the caller supplied at least
    /// one usable identity anchor (`expected_start_time` > 0 or a non-empty
    /// `expected_exe`) and that anchor matches the live process.
    pub fn signal_process(
        pid: u32,
        signal: i32,
        expected_start_time: Option<u64>,
        expected_exe: Option<&str>,
    ) -> PrivilegedResult {
        // A PID that does not fit in pid_t would be truncated by the `as i32`
        // conversions below. `u32::MAX as i32` is -1, and `kill(-1, SIGKILL)`
        // signals EVERY process the helper can reach. Reject the whole range.
        if pid == 0 || pid > i32::MAX as u32 {
            return PrivilegedResult::Error {
                code: "EPERM".into(),
                message: "Invalid target PID: out of range".into(),
            };
        }
        if pid == 1 {
            return PrivilegedResult::Error {
                code: "EPERM".into(),
                message: "Targeting init / PID 1 is forbidden".into(),
            };
        }

        // Validate the signal number up-front so the pidfd and kill paths agree.
        let sig = match nix::sys::signal::Signal::try_from(signal) {
            Ok(s) => s,
            Err(_) => {
                return PrivilegedResult::Error {
                    code: "EINVAL".into(),
                    message: format!("Invalid signal number {}", signal),
                };
            }
        };
        // SIGKILL/SIGSTOP cannot be caught and are never used by the daemon's
        // response engine; refuse them so a compromised client cannot use the
        // helper as an unkillable-process lever.
        if matches!(
            sig,
            nix::sys::signal::Signal::SIGKILL | nix::sys::signal::Signal::SIGSTOP
        ) {
            return PrivilegedResult::Error {
                code: "EPERM".into(),
                message: format!("Signal {} is not permitted", signal),
            };
        }

        // Anti-PID-reuse verification: validates that the target process instance matches expected attributes.
        let verify_identity = || -> Result<(), (String, String)> {
            // Fail closed: at least one identity anchor must be supplied and usable.
            let has_start_anchor = matches!(expected_start_time, Some(v) if v > 0);
            let has_exe_anchor = matches!(expected_exe, Some(v) if !v.trim().is_empty());
            if !has_start_anchor && !has_exe_anchor {
                return Err((
                    "EPERM".to_string(),
                    "Identity verification is required: expected_start_time or expected_exe must be supplied"
                        .to_string(),
                ));
            }

            if let Some(exp_start) = expected_start_time {
                if exp_start > 0 {
                    let stat_path = format!("/proc/{}/stat", pid);
                    let content = std::fs::read_to_string(&stat_path).map_err(|e| {
                        (
                            "ESRCH".to_string(),
                            format!("Cannot read {}: {}", stat_path, e),
                        )
                    })?;
                    let rparen = content.rfind(')').ok_or_else(|| {
                        (
                            "EBADF".to_string(),
                            format!("Malformed stat for PID {}", pid),
                        )
                    })?;
                    let rest = &content[rparen + 1..];
                    let fields: Vec<&str> = rest.split_whitespace().collect();
                    let starttime_str = fields.get(19).ok_or_else(|| {
                        (
                            "EBADF".to_string(),
                            format!("Missing starttime field in stat for PID {}", pid),
                        )
                    })?;
                    let curr_start = starttime_str.parse::<u64>().map_err(|e| {
                        (
                            "EBADF".to_string(),
                            format!("Failed to parse starttime for PID {}: {}", pid, e),
                        )
                    })?;
                    if curr_start != exp_start {
                        return Err((
                            "ESRCH".to_string(),
                            format!(
                                "PID reuse detected: expected start_time {}, found {}",
                                exp_start, curr_start
                            ),
                        ));
                    }
                }
            }

            if let Some(exp_exe) = expected_exe {
                let exp_clean = exp_exe.trim().trim_end_matches(" (deleted)");
                if exp_clean.is_empty() {
                    return Err((
                        "EPERM".to_string(),
                        "expected_exe must not be empty".to_string(),
                    ));
                }
                let exe_link = format!("/proc/{}/exe", pid);
                let actual = std::fs::read_link(&exe_link).map_err(|e| {
                    (
                        "ESRCH".to_string(),
                        format!("Cannot readlink {}: {}", exe_link, e),
                    )
                })?;
                let actual_str = actual.to_string_lossy();
                let actual_clean = actual_str.trim_end_matches(" (deleted)");
                // Exact match only. A suffix match would accept "/tmp/evilbash"
                // for an expectation of "/bin/bash".
                if actual_clean != exp_clean {
                    return Err((
                        "ESRCH".to_string(),
                        format!(
                            "PID reuse detected: expected exe '{}', found '{}'",
                            exp_exe, actual_clean
                        ),
                    ));
                }
            }
            Ok(())
        };

        #[cfg(target_os = "linux")]
        {
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) }
                as libc::c_int;
            if fd >= 0 {
                if let Err((code, message)) = verify_identity() {
                    unsafe { libc::close(fd) };
                    warn!(
                        "Privileged helper rejected signal to PID {}: {}",
                        pid, message
                    );
                    return PrivilegedResult::Error { code, message };
                }

                let res = unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        fd,
                        // Explicit c_long cast: `syscall` is variadic and reads every
                        // argument as a full machine word.
                        sig as libc::c_long,
                        std::ptr::null::<libc::siginfo_t>(),
                        0 as libc::c_long,
                    )
                };
                unsafe { libc::close(fd) };
                if res == 0 {
                    return PrivilegedResult::Ok(
                        serde_json::json!({ "signaled": true, "pid": pid }),
                    );
                } else {
                    let err = nix::Error::last();
                    return PrivilegedResult::Error {
                        code: "ESRCH".into(),
                        message: err.to_string(),
                    };
                }
            }
        }

        // If pidfd_open is unavailable (e.g. Linux < 5.3 or sandbox), verify before kill fallback
        if let Err((code, message)) = verify_identity() {
            warn!(
                "Privileged helper fallback rejected signal to PID {}: {}",
                pid, message
            );
            return PrivilegedResult::Error { code, message };
        }

        let nix_pid = nix::unistd::Pid::from_raw(pid as i32);

        match nix::sys::signal::kill(nix_pid, sig) {
            Ok(_) => PrivilegedResult::Ok(serde_json::json!({ "signaled": true, "pid": pid })),
            Err(e) => PrivilegedResult::Error {
                code: "ESRCH".into(),
                message: e.to_string(),
            },
        }
    }

    /// Dispatches a privileged operation request after authorising the peer.
    ///
    /// Authorisation is per-operation, not per-connection:
    /// - `Ping` and `Firewall(...)` may be issued by root or by the unprivileged
    ///   `sentinel` service account (the daemon needs to install firewall state).
    /// - `SignalProcess` may be issued by root or by the `sentinel` service
    ///   account, because terminating a process owned by another user is the
    ///   daemon's core function. The protection is not the peer UID but the
    ///   mandatory identity anchor: the request must carry a matching
    ///   `expected_start_time` or an exact `expected_exe`, PID 1 is refused,
    ///   and SIGKILL/SIGSTOP are refused.
    ///
    /// The helper deliberately exposes **no** operation that runs attacker
    /// supplied code or scripts as root: there is no raw nftables batch variant,
    /// and every firewall change is built and validated inside this crate.
    pub fn dispatch(op: PrivilegedOp, peer: PeerIdentity) -> PrivilegedResult {
        if !peer.is_root && !peer.is_sentinel_service {
            warn!(
                "SECURITY: rejecting privileged operation from unauthorized peer (uid {})",
                peer.uid
            );
            return PrivilegedResult::Error {
                code: "EPERM".into(),
                message: "Unauthorized peer".into(),
            };
        }

        match op {
            PrivilegedOp::Ping => PrivilegedResult::Ok(serde_json::json!({ "status": "pong" })),
            PrivilegedOp::Firewall(fw_op) => Self::execute_firewall_op(fw_op),
            PrivilegedOp::SignalProcess {
                pid,
                signal,
                expected_start_time,
                expected_exe,
            } => Self::signal_process(pid, signal, expected_start_time, expected_exe.as_deref()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_privileged_signal_rejects_pid_1() {
        let res = PrivilegedExecutor::signal_process(1, libc::SIGTERM, None, None);
        match res {
            PrivilegedResult::Error { code, message } => {
                assert_eq!(code, "EPERM");
                assert!(message.contains("forbidden"));
            }
            _ => panic!("Expected rejection for PID 1"),
        }
    }

    #[test]
    fn test_privileged_signal_rejects_mismatched_start_time() {
        let current_pid = std::process::id();
        let res = PrivilegedExecutor::signal_process(
            current_pid,
            libc::SIGCONT,
            Some(999_999_999_999),
            None,
        );
        match res {
            PrivilegedResult::Error { code, message } => {
                assert_eq!(code, "ESRCH");
                assert!(message.contains("PID reuse detected"));
            }
            _ => panic!("Expected rejection on mismatched start_time"),
        }
    }

    #[test]
    fn test_privileged_signal_rejects_mismatched_exe() {
        let current_pid = std::process::id();
        let res = PrivilegedExecutor::signal_process(
            current_pid,
            libc::SIGCONT,
            None,
            Some("/tmp/fake_binary_never_exists"),
        );
        match res {
            PrivilegedResult::Error { code, message } => {
                assert_eq!(code, "ESRCH");
                assert!(message.contains("PID reuse detected"));
            }
            _ => panic!("Expected rejection on mismatched binary name"),
        }
    }

    #[test]
    fn test_privileged_nft_rejects_flush_ruleset() {
        let res = PrivilegedExecutor::execute_nft_batch("flush ruleset\n");
        match res {
            PrivilegedResult::Error { code, message } => {
                assert_eq!(code, "EPERM");
                assert!(
                    message.contains("'flush ruleset' is prohibited"),
                    "unexpected message: {}",
                    message
                );
            }
            _ => panic!("Expected rejection of flush ruleset"),
        }
    }

    #[test]
    fn test_privileged_nft_rejects_foreign_tables() {
        let res = PrivilegedExecutor::execute_nft_batch("flush table ip filter\n");
        match res {
            PrivilegedResult::Error { code, message } => {
                assert_eq!(code, "EPERM");
                assert!(
                    message.contains("foreign object"),
                    "unexpected message: {}",
                    message
                );
            }
            _ => panic!("Expected rejection of foreign table"),
        }
    }

    #[test]
    fn test_privileged_nft_rejects_flush_ruleset_in_any_spacing() {
        // A naive substring check for "flush ruleset" is bypassed by extra
        // whitespace, which nft's tokenizer accepts.
        for script in [
            "flush ruleset\n",
            "flush  ruleset\n",
            "flush\truleset\n",
            "flush ruleset",
        ] {
            match PrivilegedExecutor::execute_nft_batch(script) {
                PrivilegedResult::Error { code, .. } => {
                    assert_eq!(code, "EPERM", "script: {}", script)
                }
                _ => panic!("Expected rejection of flush ruleset variant: {:?}", script),
            }
        }
    }

    #[test]
    fn test_privileged_nft_rejects_include_directive() {
        // `include` loads a file whose contents are never inspected by the
        // validator, so it must be rejected outright.
        let res =
            PrivilegedExecutor::execute_nft_batch("include \"/var/lib/sentinel/payload.nft\"\n");
        match res {
            PrivilegedResult::Error { code, message } => {
                assert_eq!(code, "EPERM");
                assert!(message.contains("include"));
            }
            _ => panic!("Expected rejection of include directive"),
        }
    }

    #[test]
    fn test_privileged_nft_rejects_foreign_table_statements() {
        // Statements that touch a foreign table without the literal word
        // "table" must also be rejected.
        for script in [
            "flush chain inet filter input\n",
            "delete chain inet filter input\n",
            "add rule inet filter output accept\n",
            "add element inet filter ssh_allow { 1.2.3.4 }\n",
            "add table inet sentinelX\n",
        ] {
            match PrivilegedExecutor::execute_nft_batch(script) {
                PrivilegedResult::Error { code, .. } => {
                    assert_eq!(code, "EPERM", "script: {}", script)
                }
                _ => panic!(
                    "Expected rejection of foreign table statement: {:?}",
                    script
                ),
            }
        }
    }

    #[test]
    fn test_privileged_nft_accepts_own_ruleset() {
        // The internally generated rulesets must still pass validation.
        for script in [
            "add table inet sentinel\n",
            "delete table inet sentinel\n",
            "add chain inet sentinel input { type filter hook input priority 0; policy accept; }\n",
            "add rule inet sentinel output ip daddr @blocked_v4 counter drop\n",
            "add rule inet sentinel output oif lo accept\n",
            "add set inet sentinel blocked_v4 { type ipv4_addr; }\n",
            "add element inet sentinel blocked_v4 { 1.2.3.4 }\n",
            "add rule inet sentinel output tcp dport 8080 counter drop\n",
        ] {
            // The validator is what is under test here; applying the script
            // requires a live netfilter stack.
            assert!(
                validate_nft_script(script).is_ok(),
                "script rejected: {}",
                script
            );
        }
    }

    #[test]
    fn test_raw_nft_batch_variant_is_gone_from_the_wire_protocol() {
        // The deprecated raw-batch variant must not be reachable over the
        // socket: a client must not be able to hand the helper an nft script.
        let payload = r#"{"ApplyNftablesBatch":{"batch":"flush ruleset"}}"#;
        assert!(
            serde_json::from_str::<PrivilegedOp>(payload).is_err(),
            "ApplyNftablesBatch must no longer deserialise"
        );
    }

    #[test]
    fn test_signal_process_rejects_out_of_range_pid() {
        // `pid as i32` truncation would turn u32::MAX into -1, and
        // `kill(-1, SIGKILL)` signals every process on the host.
        let res = PrivilegedExecutor::signal_process(u32::MAX, libc::SIGTERM, None, None);
        match res {
            PrivilegedResult::Error { code, .. } => assert_eq!(code, "EPERM"),
            _ => panic!("Expected rejection of out-of-range PID"),
        }

        let res = PrivilegedExecutor::signal_process(0, libc::SIGTERM, None, None);
        match res {
            PrivilegedResult::Error { code, .. } => assert_eq!(code, "EPERM"),
            _ => panic!("Expected rejection of PID 0"),
        }

        let res = PrivilegedExecutor::signal_process(1, libc::SIGTERM, None, None);
        match res {
            PrivilegedResult::Error { code, .. } => assert_eq!(code, "EPERM"),
            _ => panic!("Expected rejection of PID 1"),
        }
    }

    #[test]
    fn test_signal_process_requires_identity_anchor() {
        // Without an identity anchor the helper cannot rule out PID reuse,
        // so it must fail closed instead of signalling.
        let res = PrivilegedExecutor::signal_process(std::process::id(), libc::SIGTERM, None, None);
        match res {
            PrivilegedResult::Error { code, message } => {
                assert_eq!(code, "EPERM");
                assert!(message.contains("Identity verification"));
            }
            _ => panic!("Expected rejection without an identity anchor"),
        }

        // An empty expected_exe must not count as an anchor.
        let res =
            PrivilegedExecutor::signal_process(std::process::id(), libc::SIGTERM, None, Some(""));
        match res {
            PrivilegedResult::Error { code, .. } => assert_eq!(code, "EPERM"),
            _ => panic!("Expected rejection with an empty expected_exe"),
        }
    }

    #[test]
    fn test_signal_process_rejects_kill_and_stop() {
        let res = PrivilegedExecutor::signal_process(
            std::process::id(),
            libc::SIGKILL,
            Some(1),
            Some("/bin/sh"),
        );
        match res {
            PrivilegedResult::Error { code, .. } => assert_eq!(code, "EPERM"),
            _ => panic!("Expected rejection of SIGKILL"),
        }
    }

    #[test]
    fn test_build_isolation_batch_validation() {
        // Valid None
        let res = PrivilegedExecutor::build_isolation_batch("None", &[], &[], &[], true);
        assert!(res.is_ok());
        let batch = res.unwrap();
        assert!(batch.contains("table inet sentinel"));

        // Invalid trusted IP
        let res = PrivilegedExecutor::build_isolation_batch(
            "Restricted",
            &["192.168.1.300".to_string()],
            &[],
            &[],
            true,
        );
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().0, "EINVAL");

        // Invalid blocked IP
        let res = PrivilegedExecutor::build_isolation_batch(
            "Selective",
            &[],
            &["not-an-ip".to_string()],
            &[8080],
            true,
        );
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().0, "EINVAL");

        // Unknown tier
        let res = PrivilegedExecutor::build_isolation_batch("SuperIsolation", &[], &[], &[], true);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().0, "EINVAL");
    }

    #[test]
    fn test_isolation_batch_respects_fail_closed_mode() {
        // With bypass disabled the queue rules must not carry the `bypass`
        // keyword, otherwise a stopped daemon silently accepts traffic.
        let batch = PrivilegedExecutor::build_isolation_batch("None", &[], &[], &[], false)
            .expect("valid tier");
        assert!(
            !batch.contains("bypass"),
            "fail-closed ruleset must not bypass the queue: {}",
            batch
        );

        let batch = PrivilegedExecutor::build_isolation_batch("None", &[], &[], &[], true)
            .expect("valid tier");
        assert!(batch.contains("bypass"));
    }

    #[test]
    fn test_anti_lockout_arm_and_confirm() {
        // Redirect the helper state out of /run so the test does not need root.
        let tmp = std::env::temp_dir().join(format!("sentinel-state-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        std::env::set_var("SENTINEL_STATE_DIR", &tmp);

        let res = PrivilegedExecutor::arm_anti_lockout(60, vec!["10.0.0.1".into()]);
        match res {
            PrivilegedResult::Ok(val) => {
                assert_eq!(val["armed"], true);
                assert!(lockout_state_path().exists());
            }
            _ => panic!("Expected arm_anti_lockout to succeed"),
        }

        let res = PrivilegedExecutor::confirm_anti_lockout();
        match res {
            PrivilegedResult::Ok(val) => {
                assert_eq!(val["confirmed"], true);
                assert!(!lockout_state_path().exists());
            }
            _ => panic!("Expected confirm_anti_lockout to succeed"),
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
