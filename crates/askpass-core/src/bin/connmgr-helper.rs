//! Console-subsystem companion binary for `connmgr`.
//!
//! Operates in two modes:
//! 1. `$SSH_ASKPASS` mode (`CONNMGR_ASKPASS_SESSION` set): forwards prompts over peer-authenticated
//!    local IPC, returns one-shot vault secrets or GUI interactive responses on stdout, and zeroes
//!    buffers before exiting.
//! 2. Launch trampoline mode (`--launch-ssh <session_id>`): claims the launch descriptor over local
//!    IPC, spawns `ssh` directly with an explicit argument array (no shell), waits for `ssh` exit,
//!    and notifies the IPC server so the session closes cleanly.

use std::io::{self, Write};
use std::process::Command;

use askpass_core::helper_client::{self, AskpassOutcome};
use askpass_core::{is_valid_session_id, validate_host_alias};
use zeroize::Zeroize;

fn main() {
    let code = run();
    std::process::exit(code);
}

fn run() -> i32 {
    if let Ok(mut askpass_token) = std::env::var("CONNMGR_ASKPASS_SESSION")
        && !askpass_token.is_empty()
    {
        let code = run_askpass_mode(&askpass_token);
        askpass_token.zeroize();
        return code;
    }

    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 && args[1] == "--launch-ssh" {
        return run_launch_mode(&args[2]);
    }

    let _ = writeln!(
        io::stderr(),
        "usage: connmgr-helper --launch-ssh <session_id>"
    );
    2
}

fn run_askpass_mode(askpass_token: &str) -> i32 {
    if !is_valid_session_id(askpass_token) {
        return 1;
    }

    let Ok(ipc_addr) = std::env::var("CONNMGR_IPC_ADDR") else {
        return 1;
    };
    if ipc_addr.is_empty() {
        return 1;
    }

    let prompt = std::env::args().nth(1).unwrap_or_default();
    match helper_client::request_askpass(&ipc_addr, askpass_token, &prompt) {
        Ok(AskpassOutcome::Answer(mut answer)) => {
            let mut line = Vec::with_capacity(answer.len() + 1);
            line.extend_from_slice(answer.as_bytes());
            line.push(b'\n');
            answer.zeroize();

            let mut stdout = io::stdout().lock();
            let write_res = stdout.write_all(&line).and_then(|()| stdout.flush());
            line.zeroize();

            if write_res.is_ok() { 0 } else { 1 }
        }
        Ok(AskpassOutcome::Cancel) | Err(_) => 1,
    }
}

fn run_launch_mode(session_id: &str) -> i32 {
    let exit_code = run_launch_session(session_id);
    let is_tty = std::io::IsTerminal::is_terminal(&io::stdin());
    let mut stdin_lock = io::stdin().lock();
    let mut stderr_lock = io::stderr().lock();
    pause_if_interactive_error(exit_code, is_tty, &mut stdin_lock, &mut stderr_lock);
    exit_code
}

fn pause_if_interactive_error<R: io::BufRead, W: io::Write>(
    exit_code: i32,
    is_tty: bool,
    reader: &mut R,
    writer: &mut W,
) {
    if exit_code == 0 || !is_tty {
        return;
    }
    let _ = writeln!(writer, "\nconnmgr-helper: exited with status {exit_code}.");
    let _ = write!(writer, "Press Enter to close...");
    let _ = writer.flush();
    let mut buf = String::new();
    let _ = reader.read_line(&mut buf);
}

fn resolve_askpass_executable(
    argv0: Option<&std::ffi::OsStr>,
    current_exe: io::Result<std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    let cur = current_exe.ok();
    if let (Some(arg0), Some(cur_path)) = (argv0, cur.as_ref()) {
        let candidate = std::path::Path::new(arg0);
        if candidate.is_absolute()
            && !candidate.to_string_lossy().chars().any(char::is_whitespace)
            && candidate.is_file()
            && std::fs::canonicalize(candidate).ok() == std::fs::canonicalize(cur_path).ok()
        {
            return Some(candidate.to_path_buf());
        }
    }
    cur
}

fn run_launch_session(session_id: &str) -> i32 {
    if !is_valid_session_id(session_id) {
        let _ = writeln!(io::stderr(), "connmgr-helper: invalid session id");
        return 2;
    }

    let claimed = match helper_client::claim_launch(session_id) {
        Ok(desc) => desc,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "connmgr-helper: failed to claim launch session: {err}"
            );
            return 1;
        }
    };

    if let Err(err) = validate_host_alias(&claimed.host_alias) {
        let _ = writeln!(io::stderr(), "connmgr-helper: {err}");
        helper_client::notify_exit(&claimed.ipc_addr, session_id, &claimed.askpass_token, 1);
        return 1;
    }

    let mut cmd = Command::new(&claimed.ssh_binary);
    if let Some(cfg) = &claimed.ssh_config_path {
        cmd.arg("-F").arg(cfg);
    }
    cmd.arg("--").arg(&claimed.host_alias);

    if claimed.has_host_password || claimed.has_key_passphrase {
        let argv0 = std::env::args_os().next();
        let Some(helper_exe) =
            resolve_askpass_executable(argv0.as_deref(), std::env::current_exe())
        else {
            let _ = writeln!(
                io::stderr(),
                "connmgr-helper: failed to locate current executable"
            );
            helper_client::notify_exit(&claimed.ipc_addr, session_id, &claimed.askpass_token, 1);
            return 1;
        };
        cmd.env("SSH_ASKPASS", helper_exe);
        cmd.env("SSH_ASKPASS_REQUIRE", "force");
        cmd.env("CONNMGR_ASKPASS_SESSION", &claimed.askpass_token);
        cmd.env("CONNMGR_IPC_ADDR", &claimed.ipc_addr);
    } else {
        cmd.env_remove("SSH_ASKPASS_REQUIRE");
        cmd.env_remove("CONNMGR_ASKPASS_SESSION");
        cmd.env_remove("CONNMGR_IPC_ADDR");
    }

    let exit_code = match cmd.status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "connmgr-helper: failed to launch '{}': {err}",
                claimed.ssh_binary.display()
            );
            1
        }
    };

    helper_client::notify_exit(
        &claimed.ipc_addr,
        session_id,
        &claimed.askpass_token,
        exit_code,
    );
    exit_code
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn pause_if_interactive_error_only_prompts_on_nonzero_tty_exit() {
        let mut out = Vec::new();
        let mut input = Cursor::new(b"\n");
        pause_if_interactive_error(0, true, &mut input, &mut out);
        assert!(out.is_empty(), "exit 0 must not pause or print prompt");

        let mut out = Vec::new();
        let mut input = Cursor::new(b"\n");
        pause_if_interactive_error(1, false, &mut input, &mut out);
        assert!(out.is_empty(), "non-tty must not pause or print prompt");

        let mut out = Vec::new();
        let mut input = Cursor::new(b"\n");
        pause_if_interactive_error(255, true, &mut input, &mut out);
        let text = String::from_utf8(out).expect("utf8 prompt");
        assert!(text.contains("255"));
        assert!(text.contains("Press Enter to close"));
        assert_eq!(input.position(), 1, "must consume Enter line");
    }

    #[cfg(unix)]
    #[test]
    fn resolve_askpass_executable_prefers_space_free_argv0_symlink_to_current_exe() {
        let base = std::env::temp_dir().join(format!("connmgr_helper_unit_{}", std::process::id()));
        let spaced_dir = base.join("with space");
        let runtime_dir = base.join("runtime");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&spaced_dir).expect("create spaced dir");
        std::fs::create_dir_all(&runtime_dir).expect("create runtime dir");

        let target = spaced_dir.join("connmgr-helper");
        std::fs::write(&target, b"#!/bin/sh\n").expect("write target");
        let link = runtime_dir.join("connmgr-helper");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        let chosen = resolve_askpass_executable(Some(link.as_os_str()), Ok(target.clone()))
            .expect("resolved askpass executable");
        assert_eq!(chosen, link);

        let unrelated = runtime_dir.join("other-bin");
        std::fs::write(&unrelated, b"#!/bin/sh\n").expect("write unrelated");
        let fallback = resolve_askpass_executable(Some(unrelated.as_os_str()), Ok(target.clone()))
            .expect("fallback to current_exe");
        assert_eq!(fallback, target);

        let _ = std::fs::remove_dir_all(&base);
    }
}
