# Sentinel-RS: Privilege Separation & Security Model

## 1. Architectural Philosophy

Sentinel-RS adheres to the **Principle of Least Privilege (PoLP)** and the **Defense-in-Depth** model. The platform divides responsibilities across two independent processes running in separate security domains:

1. **`sentineld` (Telemetry, Detection & Lineage Daemon)**:
   - Evaluates process behavior, manages the Lineage DAG, calculates risk scores, and maintains the SQLite database.
   - Runs as the unprivileged `sentinel` account and **cannot write nftables rules** — every firewall change is built and applied by the privileged helper.
2. **`sentinel-privileged` (Privileged Operations Helper)**:
   - Minimal, tightly audited micro-daemon running as `root` with strictly bounded capabilities.
   - Executes only predefined, structured security operations requested over an authenticated Unix socket.
   - Has zero shell execution capabilities (cannot run `/bin/sh` or arbitrary commands), and exposes **no operation that accepts a caller-supplied script**.

---

## 2. Capability Matrix

| Binary | Linux Capabilities Retained | Justification |
| :--- | :--- | :--- |
| `sentineld` | `CAP_DAC_READ_SEARCH`, `CAP_PERFMON`, `CAP_BPF`, `CAP_KILL` | Reading `/proc/<pid>/stat`, inspecting binary hashes, reading eBPF tracepoint streams, loading BPF programs. `CAP_KILL` is required to terminate a process owned by another user — the terminate sequence (`SIGSTOP` → re-verify identity → `SIGTERM` → `SIGKILL`) has to run in a single process so that identity can be re-checked between signals. |
| `sentinel-privileged` | `CAP_NET_ADMIN`, `CAP_KILL`, `CAP_BPF` | Managing netfilter tables via `nftables`, sending signals via `pidfd_send_signal`, loading BPF programs into kernel memory. |

> **Deliberate omission:** `CAP_NET_ADMIN` is **not** granted to `sentineld`. Writing
> firewall rules is the helper's job, and the helper builds and validates every
> ruleset itself. Keeping the capability on the daemon would make the privilege
> boundary nominal rather than real, because the daemon could then write
> arbitrary firewall rules on its own.

---

## 3. Privileged Helper IPC Protocol

### 3.1 Unix Socket Transport
- **Path**: `/run/sentinel/privileged.sock`
- **File Mode**: `0660`, owner `root`, group `sentinel` (the unprivileged daemon's group). Falls back to `0600` when no `sentinel` account exists.
- **Authentication**: The helper queries the kernel for peer credentials via `getsockopt(..., SO_PEERCRED)`. Connections from a UID that is neither `root` nor the `sentinel` service account are rejected and the connection is closed without being served.
- **Read Timeout**: 5 seconds per request. A client that connects and never sends a complete line loses its slot after 5 s instead of holding it forever.

### 3.2 Bounded Resources & Anti-DoS
- **Concurrency Semaphore**: At most 16 concurrent requests. Additional connections receive `EBUSY` and are closed.
- **Message Size Limit**: Request payloads are bounded to 64 KB (`65536` bytes). Payloads exceeding this limit trigger an `EMSGSIZE` error and socket teardown.

### 3.3 Strongly-Typed API Operations

The helper rejects raw shell strings and raw nftables scripts. It only accepts typed JSON requests conforming to `PrivilegedOp`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PrivilegedOp {
    /// Strongly-typed firewall operations, built and validated inside the helper.
    Firewall(FirewallOperation),
    /// Safe process signaling via pidfd with PID 1 and anti-PID-reuse identity checks
    SignalProcess {
        pid: u32,
        signal: i32,
        expected_start_time: Option<u64>,
        expected_exe: Option<String>,
    },
    /// Query status of the privileged helper
    Ping,
}
```

`FirewallOperation` is a closed set of semantic operations (`SetupHolding`,
`ApplyIsolation`, `BlockIp`, `CleanupRules`, `ArmAntiLockout`,
`ConfirmAntiLockout`, `Rollback`). The helper translates each of them into an
nftables script **itself**, validating every IP address, port and tier name
before the script is handed to `nft`.

> **Removed:** the former `ApplyNftablesBatch { batch: String }` variant. It
> allowed a client to hand the root helper a free-form nftables script, and the
> substring checks that guarded it (`batch.contains("flush ruleset")` and a
> `table` keyword test) were bypassable — `flush  ruleset` with extra
> whitespace, statements that touch a foreign table without the word `table`
> (`flush chain inet filter input`), and the `include` directive, which loads a
> file whose contents were never inspected at all. There is no longer any path
> by which a caller-supplied script reaches `nft`.

### 3.4 Invariant Enforcement
1. **Firewall Syntax Pre-Check & Whitelisting**: Every generated script is parsed statement by statement. A statement is accepted only if it is an `add`/`insert`/`delete`/`flush`/`destroy`/`list`/`create` operation and the table, chain, rule, set or element it references is `inet sentinel`. `flush ruleset` (in any whitespace spelling), the `include` directive, and any reference to a foreign table are rejected with `EPERM`. The script is additionally validated with `nft -c -f -` before it is applied.
2. **Anti-PID-Reuse & Identity Verification**: The helper independently inspects `/proc/<pid>/stat` to extract the process start time (in jiffies) and resolves `/proc/<pid>/exe`. If the process start time or executable does not match the parameters provided by `sentineld`, the signal operation is aborted immediately with `EPERM`, completely neutralizing Time-of-Check to Time-of-Use (TOCTOU) PID wrap-around attacks.
3. **Fail-Closed Identity Anchor**: A `SignalProcess` request that carries **no** usable identity anchor (`expected_start_time` is absent or zero, and `expected_exe` is absent or empty) is rejected. The helper never signals a process it has not identified.
4. **PID Range Validation**: A PID that does not fit in `pid_t` is rejected. `u32::MAX` truncated to `i32` is `-1`, and `kill(-1, SIGKILL)` signals every process on the host.
5. **Exact Executable Match**: `expected_exe` is compared for equality against the canonical `/proc/<pid>/exe` target. A suffix match would accept `/tmp/evilbash` for an expectation of `/bin/bash`.
6. **Signal Restriction**: `SIGKILL` and `SIGSTOP` are refused by the helper, so a compromised client cannot use it as an unkillable-process lever.

### 3.5 Anti-Lockout State
The anti-lockout watchdog state lives in `/run/sentinel/privileged/`, a dedicated
directory owned by root with mode `0700` — separate from the daemon's runtime
directory, which the `sentinel` account owns. The file is written through a
fresh temporary file that is then renamed over the target: `rename` does not
follow symlinks and replaces the destination atomically, so the result is
always a file the helper created itself, owned by root, with mode `0600`. When
reading, the helper additionally verifies that the file is a regular file owned
by root with no group or other permissions; anything else is ignored and
network isolation is left in place.

---

## 4. Systemd Service Sandboxing

Both services define strict systemd sandboxing directives in their unit files:

### `sentinel-privileged.service`
```ini
[Unit]
Description=Sentinel-RS Privileged Security Operations Helper
Documentation=https://github.com/woifik560/sentinel-rs
Before=sentineld.service

[Service]
Type=simple
ExecStart=/usr/local/bin/sentinel-privileged
Restart=always
RestartSec=3s
RuntimeDirectory=sentinel
RuntimeDirectoryMode=0750
CapabilityBoundingSet=CAP_NET_ADMIN CAP_KILL CAP_BPF CAP_PERFMON CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_NET_ADMIN CAP_KILL CAP_BPF CAP_PERFMON CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
RestrictNamespaces=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
ReadWritePaths=/run/sentinel
```

### `sentineld.service`
```ini
[Unit]
Description=Sentinel-RS Headless Linux HIPS/EDR Daemon
Documentation=https://github.com/woifik560/sentinel-rs
After=sentinel-privileged.service network.target network-pre.target local-fs.target
Wants=sentinel-privileged.service

[Service]
Type=notify
User=sentinel
Group=sentinel
ExecStart=/usr/local/bin/sentineld --config /etc/sentinel/config.toml --rules /etc/sentinel/rules.toml
Restart=always
RestartSec=3s
WatchdogSec=15s
RuntimeDirectory=sentinel
StateDirectory=sentinel
ConfigurationDirectory=sentinel
LogsDirectory=sentinel
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_KILL CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_KILL CAP_DAC_READ_SEARCH
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
NoNewPrivileges=yes
SystemCallFilter=@system-service @network-io bpf @signal fanotify_init fanotify_mark
SystemCallErrorNumber=EPERM
```

---

## 5. NFQUEUE Fail-Safe Mode

`nfqueue_bypass` in `[general]` of `config.toml` selects what netfilter does
when the userspace daemon is unavailable:

| Value | Behaviour | Use case |
| :--- | :--- | :--- |
| `true` (default) | The queue is bypassed and the packet is accepted — **fail-open**. | Desktops: a daemon crash must not cut the user off from the network. |
| `false` | The packet is dropped — **fail-closed**. | Servers: traffic that cannot be inspected must not pass uninspected. |

The setting is applied once at startup and is used consistently for the holding
rules and for every isolation tier, so the two can never disagree.
