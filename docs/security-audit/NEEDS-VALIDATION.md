# Needs Validation — Platform-Blocked Leads

The items below are source-grounded leads in `#[cfg(windows)]` code paths. Because `rustup target list --installed` on this Linux audit host has no Windows target toolchain (`x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnu`) and no Windows OS runtime is available locally, these paths cannot be compiled or executed here. Defensive source fixes have already been applied in the repository; they remain listed here without severity until verified on a Windows build/test runner.

---

## `CONNMGR-ASKPASS-WIN-001` — Windows Named Pipe Client Owner SID Parity

- **Affected Boundary:** Windows local IPC client authentication (`connmgr-helper` -> `\\.\pipe\connmgr-<session_id>`).
- **Source Trace:**
  1. `entrypoint` — `crates/askpass-core/src/bin/connmgr-helper.rs:80` (`run_launch_mode`) calls `helper_client::claim_launch(session_id)`.
  2. `sink` — `crates/askpass-core/src/ipc.rs:508` (`platform::IpcStream::connect`) opened the named pipe with `CreateFileW` without verifying the pipe server's owner SID or setting `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.
- **Exact Blocker:**
  - Windows target toolchain (`x86_64-pc-windows-msvc` / `x86_64-pc-windows-gnu`) and Windows OS runtime are unavailable on the Linux audit host.
- **Applied Source Patch:** Updated `crates/askpass-core/src/ipc.rs` (`IpcStream::connect` & `verify_pipe_owner_sid`) to pass `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` and verify pipe server ownership via `GetSecurityInfo(SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION)` + `EqualSid` against the current process token user SID.
- **Validation Plan:**
  - **Local / CI (Windows):** Run `cargo check --target x86_64-pc-windows-msvc -p askpass-core` and `cargo test -p askpass-core --offline --locked` on a Windows host/runner, plus an isolated negative test against a named pipe owned by another local test account or mismatching SID.

---

## `CONNMGR-ASKPASS-WIN-002` — Windows Named Pipe Acceptor `ERROR_NO_DATA` Loop Exit

- **Affected Boundary:** Windows local IPC server accept loop (`IpcListener::bind`).
- **Source Trace:**
  1. `entrypoint` — `crates/askpass-core/src/ipc.rs:739` (`platform::IpcListener::bind`) waits on `ConnectNamedPipe` / `GetOverlappedResult`.
  2. `sink` — `crates/askpass-core/src/ipc.rs:767, 788` terminated the acceptor thread permanently on `ERROR_NO_DATA` when a client connected and disconnected before completing handshake.
- **Exact Blocker:**
  - Windows target toolchain (`x86_64-pc-windows-msvc` / `x86_64-pc-windows-gnu`) and Windows OS runtime are unavailable on the Linux audit host.
- **Applied Source Patch:** Updated `crates/askpass-core/src/ipc.rs` (`IpcListener::bind`) so both synchronous `ConnectNamedPipe` and overlapped `GetOverlappedResult` handle `ERROR_NO_DATA` by calling `DisconnectNamedPipe(current.handle)` and continuing the accept loop.
- **Validation Plan:**
  - **Local / CI (Windows):** On a Windows runner, execute a regression test that opens and immediately closes a named pipe handle to trigger `ERROR_NO_DATA`, then verifies a subsequent `Askpass` request on the same `AskpassSessionHandle` succeeds.

---

## `CONNMGR-SSHCFG-WIN-001` — Unaligned `TOKEN_USER` Pointer Cast in Windows ACL Enforcement

- **Affected Boundary:** Win32 FFI / memory alignment in `ssh-config-core` (`set_windows_owner_only_acl`).
- **Source Trace:**
  1. `entrypoint` — `crates/ssh-config-core/src/store.rs:531` (`set_windows_owner_only_acl`) allocated `let mut buf = vec![0u8; needed as usize];` (1-byte aligned).
  2. `sink` — `crates/ssh-config-core/src/store.rs:545` cast `buf.as_ptr().cast::<TOKEN_USER>()` and dereferenced `&*(...)`, causing unaligned pointer dereference UB (inconsistent with `vault-core` and `ssh-keys-core`).
- **Exact Blocker:**
  - Windows target toolchain (`x86_64-pc-windows-msvc` / `x86_64-pc-windows-gnu`) and Windows OS runtime are unavailable on the Linux audit host.
- **Applied Source Patch:** Updated `crates/ssh-config-core/src/store.rs` to allocate `vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())]` and read via `std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>())`, matching `vault-core` and `ssh-keys-core`.
- **Validation Plan:**
  - **Local / CI (Windows):** Run `cargo test -p ssh-config-core --offline --locked` on a Windows host/runner (including debug-assertion pointer-alignment checks) to confirm `SshConfigStore::save_atomic` and backup creation succeed without alignment faults.
