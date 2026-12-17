# Unsafe Code Audit

Every `unsafe` block in the workspace, with the invariant each one relies on.
The rule followed throughout: a syscall wrapper is written by hand only when
`nix` has no safe equivalent, and the block is kept as small as the call
itself.

Run `grep -rn "unsafe {" crates/` to list them.

## `crates/sentinel-privileged/src/server.rs` — 4 blocks

Process signalling via `pidfd`. The helper runs as root, so an unsound block
here is a privilege-escalation surface.

| Location | Call | Invariant |
| :--- | :--- | :--- |
| `signal_process` | `SYS_pidfd_open` | The PID is validated to be in `1..=i32::MAX` before the call. `pidfd_open` cannot fail in a way that leaves a dangling descriptor: it returns a negative errno, which is checked. |
| `signal_process` | `SYS_pidfd_send_signal` | The signal number is validated with `Signal::try_from` and `SIGKILL`/`SIGSTOP` are refused, so the kernel receives a known-good number. The argument is cast to `c_long` because `syscall` is variadic and reads every argument as a machine word. |
| `signal_process` ×2 | `close(fd)` | Called on every path that opens the descriptor, including the error path after the identity check fails. No leak, no double close. |

The PID range check is the important one: `pid as i32` truncates, and
`u32::MAX as i32` is `-1`, which `kill(-1, SIGKILL)` turns into "signal every
process on the host". The check rejects the whole out-of-range region before
any conversion.

## `crates/sentineld/src/response/process_term.rs` — 4 blocks

The daemon's own termination path: `pidfd_open`, `pidfd_send_signal`, and the
matching `close` calls. The PID arrives from the kernel's own event stream
rather than from a socket, and the identity is re-verified under `SIGSTOP`
before the process is killed. The signal numbers are `nix::sys::signal`
constants, so no raw number is passed to the syscall.

## `crates/sentineld/src/collector/event_normalizer.rs` — 3 blocks

Deserialising the `#[repr(C)]` structures the eBPF programs write into the
ring buffer.

The pattern is always the same, and it is sound:

1. The length of the byte slice is compared against
   `size_of::<RawXEvent>()` **before** the read, so the read can never go past
   the end of the buffer.
2. `std::ptr::read_unaligned` is used rather than a plain dereference, because
   the ring buffer does not guarantee alignment.
3. The source is a byte buffer that was fully initialised by `read`, so the
   bytes being read — including any padding between fields — are initialised.
   There is no uninitialised read.

The `#[repr(C)]` structures have no padding between their fields
(`u32, u32, [u8; N], u32, u64, u64, u32` and `u32, u32`), so the Rust layout
matches the C layout the kernel writes byte for byte.

## `crates/sentinel-ebpf/src/loader.rs` — 12 blocks

`fanotify` setup and event decoding.

| Group | Calls | Invariant |
| :--- | :--- | :--- |
| Setup | `fanotify_init`, `fanotify_mark` | Return values are checked; a failed call falls back to tracepoint mode rather than continuing with a half-initialised handle. |
| Event loop | `poll`, `read` | The read length is bounded by the buffer size that was allocated for it, and a short read is handled. |
| Decoding | `fanotify_event_metadata` cast | The cast is only reached after the loop condition has verified that at least `size_of::<fanotify_event_metadata>()` bytes remain in the buffer, and `event_len == 0` is treated as the end of the buffer. |
| Metadata | `fstat` | The `stat` buffer is zero-initialised with `MaybeUninit::zeroed()` before the call, and the result is only read when `fstat` returned success. |

`fanotify` is a monitoring facility, not an enforcement one, in this project:
the permission mode is used, but the deny decision is taken in userspace
after the event has been decoded.

## Removed

Two blocks that did not need to exist:

- `crates/sentineld/src/storage/database.rs` used `libc::statvfs` with a
  `MaybeUninit` and an `assume_init`. It now uses `nix::sys::statvfs::statvfs`,
  which allocates and initialises the struct itself.
- `crates/sntctl/src/main.rs` declared `extern "C" { fn geteuid() -> u32; }` to
  test for root. It now uses `nix::unistd::geteuid()`.

## Rule for new code

Before adding an `unsafe` block:

1. Check whether `nix` already has a safe wrapper. It covers `statvfs`,
   `geteuid`, `kill`, `pidfd_send_signal`-adjacent signal handling, socket
   options and peer credentials.
2. If a raw syscall is unavoidable, validate every argument the kernel will
   trust — in particular every integer that will be narrowed, and every
   pointer that will be derived from a length.
3. Keep the block to the call itself. No logic that can be expressed safely
   belongs inside it.
4. Write down the invariant here.
