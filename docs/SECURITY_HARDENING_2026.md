# Security Hardening — September 2026

Summary of the security review and the fixes that came out of it. The
original review is reproduced in `AUDIT/` and `docs/audit/`; this file
records what was changed and why.

Everything below was verified on a Debian 13 / kernel 6.12 host and in CI:
`cargo fmt --check` clean, `cargo clippy --locked --workspace --all-targets
-D warnings` clean, 140 tests passing (also inside the QEMU guest with
`lsm=...,bpf`), `cargo audit` reporting no vulnerabilities, and
`cargo deny check` exiting 0.

## Critical

### The raw nftables batch operation is gone

`PrivilegedOp::ApplyNftablesBatch { batch: String }` was still present in the
wire protocol and still dispatched by the helper, so any client of the
privileged socket could hand the root helper a free-form nftables script.

Its guard was two substring checks, both bypassable:

- `batch.contains("flush ruleset")` does not normalise whitespace, so
  `flush  ruleset` or `flush\truleset` passed — and nft's tokenizer accepts
  arbitrary whitespace between keywords. The entire host ruleset (UFW,
  firewalld, other tools' tables) could be flushed by the root helper.
- The table check only fired on lines containing the literal word `table`.
  `flush chain inet filter input`, `delete chain inet filter input`,
  `add rule inet filter output accept` and `add element inet filter
  ssh_allow { 1.2.3.4 }` all touched a foreign table without it.
- `include "/var/lib/sentinel/payload.nft"` was not filtered at all. The nft
  `include` directive loads a file whose contents were never inspected, and
  the helper runs as root, so the unprivileged `sentinel` account could plant
  a file and have the root helper execute it.

The variant has been removed from the enum, and the helper now has no
operation that accepts a caller-supplied script. Every firewall change goes
through the typed `FirewallOperation` enum, and the script is built and
validated inside the helper.

### The PID truncation is fixed

`signal_process` converted the caller's `u32` PID with `pid as i32`.
`u32::MAX` becomes `-1`, and `kill(-1, SIGKILL)` signals every process the
helper can reach. The helper runs as root.

The identity check that should have prevented this was optional:
`expected_start_time: None` skipped it, `Some(0)` skipped it, and
`expected_exe: Some("")` matched everything because `"".ends_with("")` is
true.

The helper now rejects any PID outside `1..=i32::MAX`, requires at least one
usable identity anchor, compares the executable path for equality rather than
by suffix, and refuses `SIGKILL`/`SIGSTOP`.

## High

| Issue | Fix |
| :--- | :--- |
| No read timeout in the privileged helper. A client that connected and never sent a newline held its concurrency permit forever; sixteen of those starved the helper and pushed the daemon onto its direct, unvalidated nftables path. | 5 s read timeout, mirroring the daemon's IPC server. |
| The anti-lockout state file — whose content decides whether network isolation is rolled back to accept-all — lived in the daemon's own runtime directory, which the `sentinel` account owns. | It now lives in a dedicated root-owned `0700` directory, is written through a temporary file that is renamed over the target (`rename` does not follow symlinks and replaces atomically), and is only read back when it is a regular root-owned file with mode 0600. |
| A refusal from the privileged helper was logged as a warning and the same operation was then retried locally, without any of the helper's validation. | A helper rejection is terminal. The direct fallback is only used when the helper socket is genuinely absent. |
| `CAP_NET_ADMIN` was granted to the daemon, so it could write arbitrary firewall rules itself and the privilege boundary was nominal. | Removed from `sentineld.service`. The helper is now the only thing that writes nftables rules. `CAP_KILL` stays: terminating another user's process needs it, and the terminate sequence has to re-check identity between signals. |

## Medium

- **The nftables guard** is now a statement-level validator: only
  `add`/`insert`/`delete`/`flush`/`destroy`/`list`/`create` statements are
  accepted, and every table, chain, rule, set and element reference must be
  `inet sentinel`. `flush ruleset` in any spelling, the `include` directive
  and any foreign table are rejected with `EPERM`.
- **`BlockIp` was not idempotent.** `add table` failed with "File exists" when
  the table was already installed, aborting the whole atomic transaction and
  leaving the destination *unblocked*. It now deletes and re-creates the table
  like the isolation builders do.
- **`CleanupRules` reported success unconditionally**, discarding the nft exit
  status. A failed delete left the Sentinel table — and its NFQUEUE hooks —
  installed after the daemon exited. It now reports the failure.
- **Raw nftables stderr was returned to the client**, which can disclose the
  host's firewall layout. It is logged locally instead.
- **The NFQUEUE bypass was hardcoded** in the "None" and "Selective" tiers, so
  a stopped daemon silently accepted traffic. It is now the `nfqueue_bypass`
  setting, applied consistently to the holding rules and to every tier. The
  default keeps the desktop behaviour; servers should set it to `false`.
- **The incident list limit was unbounded.** `limit as i64` turned a huge
  `usize` negative, and SQLite reads a negative `LIMIT` as "no limit", so the
  whole table was loaded into memory. It is now clamped.
- **Raw client input was echoed into the daemon log**, which is an
  unauthenticated local peer. The log records the size instead.
- **`ConfigValidate` returned the raw TOML parser error**, which quotes the
  offending lines and can leak configuration content to any local user. The
  error is logged locally and a generic message is returned.
- **The management socket was never chgrp'ed** to the operator group, so the
  documented `Operator` role only worked by accident of the unit file. It is
  now set to the configured `SENTINEL_OPERATOR_GID`.

## Supply chain and build

- Every third-party GitHub Action is pinned to a full commit SHA.
- `--locked` was added to the cargo invocations, so a stale lockfile fails the
  build instead of silently resolving differently.
- `cargo-deny` was added (`deny.toml`) and Dependabot was configured
  (`.github/dependabot.yml`).
- `Cargo.lock` was regenerated. It was missing `nfq` and several transitive
  dependencies, so builds were not reproducible.
- The security contact moved from the non-routable `security@sentinel-rs.local`
  to GitHub Security Advisories.

## The Ring-0 CI job

The QEMU job failed on every commit, including the ones before this work. It
is now green.

The guest panicked with "VFS: Unable to mount root fs on unknown-block(0,0)"
for two reasons, fixed one after the other:

1. The kernel command line carried `root=/dev/ram0`. vmtest serves the guest
   root filesystem over 9p and mounts it at the kernel's default root device,
   and it already puts `rootfstype=9p` on the command line. The kernel takes
   the last `root=`, so the explicit one made the guest look for a ramdisk
   that does not exist.
2. The job copied the runner's own kernel, whose 9p support is a loadable
   module — and the early root mount cannot load modules. The job now uses
   one of the kernels vmtest publishes with 9p built in.

The command runs in the guest's `/`, which is the host's `/` and does not
contain the checkout; vmtest's own `cd` is a no-op because the action invokes
it with a relative config path. The command therefore changes into
`/mnt/vmtest`, where vmtest mounts the directory it was started from.

## A real bug the Ring-0 job found

Once the guest booted, the job caught a defect that the userspace CI run had
not: `open_sqlite_connection()` ran `PRAGMA journal_mode = WAL` on every
connection it opened.

Changing the journal mode takes a brief exclusive lock on the database, and
SQLite does not run the busy handler for it, so a reader opening a connection
while another one was doing the same failed with `SQLITE_BUSY` instead of
waiting for the 5 s busy timeout. The timeout never got a chance to apply.

The journal mode is a property of the database file and persists, so it is now
set once, in `initialize_database()`.

The test that caught it was not actually concurrent — it inserted 20 records
and then read them back in a sequential loop, so it only failed when the
timing happened to line up. It now runs the reads on their own threads while
a writer thread is still inserting, so the contention it claims to test is
really there.

## Unsafe code

`docs/UNSAFE_AUDIT.md` lists every remaining `unsafe` block with the
invariant it depends on. Two blocks that did not need to exist were removed in
favour of safe `nix` wrappers (`statvfs`, `geteuid`).

## Release signing

Release artefacts were published unsigned, so a user who downloaded a binary
from a GitHub release had no way to tell an authentic build from a modified
one. `release.yml` now signs every artefact.

The signature is a Sigstore keyless signature. The certificate is issued
against the GitHub Actions OIDC identity of the workflow run, so it binds the
artefact to this repository, this workflow and this commit without a
long-lived private key living in the repository, and it is recorded in the
public Sigstore transparency log, which makes a backdated certificate
detectable.

The release contains the three binaries as archives, the eBPF sources, the
runtime configuration, a `SHA256SUMS` manifest and the `VERIFYING.md`
instructions. The manifest is signed as well, so one signature covers the
whole release; every archive is also signed individually, so a user who
downloads a single binary does not have to trust the manifest.

## Dependency updates and the MSRV

The workspace declares `rust-version = "1.89"`, the highest version any
current dependency requires (`rusqlite` 0.43), and `.cargo/config.toml` sets
`incompatible-rust-versions = "fallback"`. Together these make Cargo pick the
newest dependency version that still compiles with the pinned toolchain.

Without them, the unattended dependency updater can propose a bump that
cannot build: `aya` 0.16 requires rustc 1.98, and `uuid` 1.16 and newer pull
`getrandom` 0.4, which requires `wasip2`. The `uuid` constraint is pinned to
`<= 1.15` in both crates that use it, with the reason recorded next to it.

## Still open

- `chrono` is unmaintained as of RUSTSEC-2026-0543, with no safe upgrade
  available. It is ignored in `deny.toml` with a TODO to migrate to `jiff` or
  `time`. It is used for timestamp handling in incident correlation and the
  storage schema, and does no parsing or arithmetic of untrusted input.
- The `aya` dependency is pinned to `0.13`, because `aya 0.16` requires
  rustc 1.98 and the toolchain this project builds with is 1.95. The
  dependency updater proposes the bump; it cannot be merged until the
  toolchain is updated.
- The Ring-0 guest uses a kernel from the vmtest project. That kernel's LSM
  configuration is not under this repository's control, so the test asserts
  the loader's behaviour and skips the strict LSM assertion when BPF LSM is
  absent. Confirming the BPF LSM path needs a kernel built with it.
