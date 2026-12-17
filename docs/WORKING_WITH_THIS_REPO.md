# Working with this repository

Notes gathered while hardening the privileged helper. They cover environment
quirks that are not obvious from the code, and that cost time to rediscover.

## Two copies of the project

The working directory contains two checkouts of the same project:

- the repository root (`crates/`, `crates/*/Cargo.toml`), at commit `2ba8688`;
- `sentinel-rs/`, a nested checkout four commits ahead, with an extra `bpf/`
  directory holding the BPF LSM sources in C.

`git status` in the root reports `?? sentinel-rs/` — the nested copy is
untracked. The nested copy is the newer tree; it is the one being worked on.
Do not "fix" changes in both trees: pick one and keep the other out of the
way.

## The OneDrive tree breaks git and some shells

The project lives under `C:\Users\anton\OneDrive\Documents\...`. Two things
follow from that:

1. **Git cannot create lock files there.** `git add` fails with
   `Unable to create '.../.git/index.lock': No such file or directory`, and
   `git hash-object -w` fails the same way. The OneDrive filter does not
   support the `O_CREAT | O_EXCL` pattern git uses for lock files.
2. **The shell cannot create files there either.** `touch`, `cp`, `cat >` and
   `cmd /c copy` all fail with `No such file or directory` or
   `Permission denied`, even though the same writes succeed through the Write
   tool and through Python. The inherited `Everyone: (DENY)(DC)` ACE on
   `C:\Users\anton\OneDrive\Documents` is the reason `docs/` in particular
   cannot be written to at all.

The practical workaround for committing: clone to a directory outside OneDrive
and work there.

```
git clone --no-hardlinks "C:/Users/anton/OneDrive/Documents/antigravity/firewall_linux/sentinel-rs" \
    "$TEMP/sentinel-work"
```

Git works normally there. Afterwards, copy the resulting `.git` back over the
original with Python (`shutil.copy2`), clearing the read-only flag OneDrive
puts on synced files before overwriting them:

```python
if target.exists():
    os.chmod(target, 0o666)
    os.remove(target)
shutil.copy2(source, target)
```

Do **not** try to `git add` directly in the OneDrive tree.

## Line endings

`core.autocrlf=true` is set. The working tree holds CRLF, the repository holds
LF, so `git status` lists files as modified while `git diff --numstat` reports
no content change. Use `git diff --numstat` (and ignore a zero result) rather
than `git status` to decide whether anything really changed.

## The test host

The Debian box used for testing is `deb@192.168.31.137`, reached through the
WSL Kali distribution, which holds the SSH key that the machine accepts:

```
wsl -d kali-linux -- bash -lc 'ssh deb@192.168.31.137 "..."'
```

The Windows `~/.ssh/id_ed25519` is a different key and is rejected by that
host.

The host itself:

- Debian 13, kernel `6.12.116+deb13-amd64`, BPF LSM active in
  `/sys/kernel/security/lsm`, so the ring-0 programs can actually load.
- `rustc`/`cargo` 1.85.1 are installed system-wide, which is **too old** for
  `rusqlite 0.43` (needs 1.89). Install rustup user-locally and use
  `~/.cargo/bin/cargo` instead:

  ```
  curl --proto '=https' --tlsv1.2 -fsSLO https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init
  curl --proto '=https' --tlsv1.2 -fsSLO https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init.sha256
  sha256sum -c rustup-init.sha256 && ./rustup-init -y --default-toolchain stable --profile minimal --no-modify-path
  ```

  Note that `curl … | sh` is rejected by the security scanner; the
  checksum-verified download above is the accepted form.

- `nft` is at `/usr/sbin/nft`, which is **not** on the PATH of a non-login
  shell. Export `PATH="/usr/sbin:$PATH"` before running anything that touches
  netfilter.
- `sudo` needs a password, so the privileged helper and the nftables
  transactions cannot be exercised end to end without one.
- `clang-19` is installed under a versioned name; there is no plain `clang`.

## Toolchain versions

`cargo fmt` and `cargo clippy` on stable 1.100 flag pre-existing code that
older toolchains accepted (unnecessary casts, `needless_bool`,
`too_many_arguments`). The CI job pins `dtolnay/rust-toolchain@stable`, so
these surface there as well. The repository was not `fmt`-clean before: run
`cargo fmt --all` before committing.

## Other notes

- `cargo deny` (0.22) does not accept `version = 2` under `[bans]` or
  `[sources]`, and `allow-osi-fsf-free` has been removed.
- `cargo deny` rejects a path dependency without a version as a wildcard
  dependency. The workspace crates therefore pin `version = "0.2.1"` next to
  their `path`.
- `chrono` is unmaintained as of RUSTSEC-2026-0543 with no safe upgrade; the
  advisory is ignored in `deny.toml` with a TODO to migrate to `jiff`.
