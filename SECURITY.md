# Sentinel-RS: Security Policy & Vulnerability Disclosure

## 1. Security Invariants

Sentinel-RS adheres to strict security design invariants:
1. **Zero Unauthenticated Access**: All IPC interfaces authenticate callers via Linux kernel `SO_PEERCRED`. No cleartext tokens or shared secrets are stored or transmitted.
2. **Fail-Closed by Default**: When process identity, verification timestamps, or kernel probes fail or time out, operations fail closed rather than assuming safety.
3. **Immutable Safety Constraints**: `PID 1` (`systemd`), `PID 2` (`kthreadd`), kernel workers, and `sentineld` itself can never be suspended or terminated by the agent.
4. **Physical Privilege Separation**: Critical system changes (nftables atomic transactions, process signals) are isolated within `sentinel-privileged`.
5. **Anti-PID-Reuse Guarantee**: Process identity incorporates start timestamps from `/proc/<pid>/stat`, canonical executable path, and inode to eliminate Time-of-Check to Time-of-Use (TOCTOU) races. Process control relies on Linux `pidfd`.
6. **Verifiable Releases**: Every published release artefact is signed with a Sigstore keyless signature bound to the GitHub Actions OIDC identity of the release workflow, and the manifest of SHA-256 checksums is signed as well. A user can therefore establish that a downloaded binary was built by this repository without trusting a long-lived key held in it.

---

## 1.1 Supply Chain Controls

| Control | Implementation |
| :--- | :--- |
| Action pinning | Every third-party GitHub Action in `ci.yml` and `release.yml` is pinned to a full commit SHA. A tag or branch reference can be re-pointed upstream at any moment, which would execute unreviewed code inside a workflow that holds repository secrets and write access. |
| Reproducible dependency resolution | All `cargo` invocations in CI pass `--locked`, so a stale lockfile fails the build instead of silently resolving to different versions. |
| Vulnerability scanning | `cargo audit` runs on every build against the RustSec advisory database. |
| Dependency policy | `cargo deny` enforces the licence allowlist, bans crates that must not enter the build, and rejects wildcard and duplicate dependencies. |
| MSRV enforcement | The workspace declares `rust-version = "1.89"`, and `.cargo/config.toml` sets `incompatible-rust-versions = "fallback"`, so an unattended dependency update cannot pull a crate that needs a newer compiler than the pinned toolchain. |
| Release signing | Release artefacts are signed with Sigstore keyless signatures. The certificate is bound to the workflow's OIDC identity and is recorded in the public transparency log. |
| Continuous updates | Dependabot opens pull requests for both Cargo dependencies and GitHub Actions, and updates the pinned SHAs without weakening the pinning. |
| Automated verification | `cargo fmt --check`, `cargo clippy -D warnings`, the full test suite and the SLA benchmarks all run on every push and pull request. |

---

## 2. Reporting Vulnerabilities

If you discover a security vulnerability in Sentinel-RS:
1. Please **do not** open a public issue on GitHub.
2. Report it privately through **GitHub Security Advisories**:
   [Security tab → Report a vulnerability](https://github.com/woifik560/sentinel-rs/security/advisories/new).
   This is the preferred channel: it reaches the maintainers without exposing
   the report to third parties, and it does not depend on mail delivery.
3. If GitHub advisories are unavailable, email the maintainer directly at
   `antonputin732@gmail.com`. Please do not use a placeholder or non-routable
   domain: an address that does not receive mail makes responsible disclosure
   impossible.
4. Provide reproduction steps, kernel version (`uname -r`), and affected component.
5. The security team will acknowledge receipt within 48 hours and work on a coordinated disclosure timeline.

### 2.1 What to include

| Field | Notes |
|---|---|
| Affected version | `sentinel-rs` version or commit SHA |
| Component | `sentineld`, `sentinel-privileged`, `sentinel-ebpf`, `sntctl` |
| Kernel | `uname -r` (BPF LSM and `pidfd` behaviour is kernel dependent) |
| Reproduction | Exact commands, including the IPC payload where relevant |
| Impact | What the attacker gains: privilege escalation, firewall bypass, information disclosure, denial of service |
