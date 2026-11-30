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
        let Ok(helper_exe) = std::env::current_exe() else {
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
