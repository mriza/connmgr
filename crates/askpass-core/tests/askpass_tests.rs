use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use askpass_core::{
    AskpassError, AskpassServer, InteractivePromptKind, InteractivePromptRequest,
    InteractivePromptResponse, LaunchPlan, PromptClass, classify_ssh_prompt,
};
use secrecy::{ExposeSecret, SecretString};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(prefix: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "connmgr_askpass_test_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn connmgr_helper_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_connmgr-helper"))
}

fn compile_mock_ssh() -> &'static PathBuf {
    static MOCK_SSH: OnceLock<PathBuf> = OnceLock::new();
    MOCK_SSH.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("connmgr_mock_ssh_{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create mock_ssh build dir");
        let src_path = dir.join("mock_ssh.rs");
        let exe_name = if cfg!(windows) {
            "mock_ssh.exe"
        } else {
            "mock_ssh"
        };
        let exe_path = dir.join(exe_name);

        let mock_src = r#"
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

fn append_log(log_path: &str, line: &str) {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .expect("open mock_ssh log");
    writeln!(f, "{line}").expect("write mock_ssh log");
}

fn invoke_askpass(askpass: &str, prompt: &str) -> (i32, String) {
    let out = Command::new(askpass)
        .arg(prompt)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn SSH_ASKPASS");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    (code, stdout)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mode = env::var("MOCK_SSH_MODE").unwrap_or_else(|_| "env_only".to_owned());
    let log_path = env::var("MOCK_SSH_LOG").expect("MOCK_SSH_LOG must be set");

    append_log(&log_path, &format!("ARGS={}", args.join("|")));

    let askpass = env::var("SSH_ASKPASS").ok();
    let askpass_req = env::var("SSH_ASKPASS_REQUIRE").ok();
    let session_env = env::var("CONNMGR_ASKPASS_SESSION").ok();

    append_log(
        &log_path,
        &format!(
            "ENV_ASKPASS_SET={}",
            askpass.as_ref().is_some_and(|v| !v.is_empty())
        ),
    );
    append_log(
        &log_path,
        &format!("ENV_ASKPASS_REQUIRE={}", askpass_req.as_deref().unwrap_or("<unset>")),
    );
    append_log(
        &log_path,
        &format!(
            "ENV_SESSION_SET={}",
            session_env.as_ref().is_some_and(|v| !v.is_empty())
        ),
    );

    match mode.as_str() {
        "env_only" => {}
        "full_flow" => {
            let askpass = askpass.expect("SSH_ASKPASS must be set in full_flow");

            // 1. First host password prompt -> vault pw1
            let (c1, o1) = invoke_askpass(&askpass, "user@10.0.0.1's password:");
            append_log(&log_path, &format!("STEP1={c1}:{}", o1.trim_end_matches(['\r', '\n'])));

            // 2. Second host password prompt (simulating wrong password) -> GUI pw2
            let (c2, o2) = invoke_askpass(&askpass, "user@10.0.0.1's password:");
            append_log(&log_path, &format!("STEP2={c2}:{}", o2.trim_end_matches(['\r', '\n'])));

            // 3. Host key verification prompt -> GUI Confirm(true) -> "yes"
            let (c3, o3) = invoke_askpass(
                &askpass,
                "Are you sure you want to continue connecting (yes/no/[fingerprint])?",
            );
            append_log(&log_path, &format!("STEP3={c3}:{}", o3.trim_end_matches(['\r', '\n'])));

            // 4. OTP prompt -> GUI Cancel -> non-zero exit
            let (c4, o4) = invoke_askpass(&askpass, "Verification code:");
            append_log(&log_path, &format!("STEP4={c4}:{}", o4.trim_end_matches(['\r', '\n'])));

            if c4 != 0 {
                std::process::exit(255);
            }
        }
        "key_passphrase_retry" => {
            let askpass = askpass.expect("SSH_ASKPASS must be set");
            let (c1, o1) = invoke_askpass(
                &askpass,
                "Enter passphrase for key '/home/u/.ssh/id_ed25519':",
            );
            append_log(&log_path, &format!("KEY1={c1}:{}", o1.trim_end_matches(['\r', '\n'])));

            let (c2, o2) = invoke_askpass(
                &askpass,
                "Enter passphrase for key '/home/u/.ssh/id_ed25519':",
            );
            append_log(&log_path, &format!("KEY2={c2}:{}", o2.trim_end_matches(['\r', '\n'])));
        }
        "delayed_askpass" => {
            let askpass = askpass.expect("SSH_ASKPASS must be set");
            let delay_ms: u64 = env::var("MOCK_SSH_DELAY_MS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(200);
            thread::sleep(Duration::from_millis(delay_ms));
            let (c1, o1) = invoke_askpass(&askpass, "user@10.0.0.1's password:");
            append_log(&log_path, &format!("DELAYED={c1}:{}", o1.trim_end_matches(['\r', '\n'])));
            if c1 != 0 {
                std::process::exit(1);
            }
        }
        other => {
            let _ = fs::write(&log_path, format!("UNKNOWN_MODE={other}\n"));
            std::process::exit(2);
        }
    }
}
"#;
        fs::write(&src_path, mock_src).expect("write mock_ssh.rs");
        let rustc = option_env!("RUSTC").unwrap_or("rustc");
        let status = Command::new(rustc)
            .arg("--edition")
            .arg("2021")
            .arg(&src_path)
            .arg("-o")
            .arg(&exe_path)
            .status()
            .expect("invoke rustc for mock_ssh");
        assert!(status.success(), "rustc failed compiling mock_ssh");
        exe_path
    })
}

#[test]
fn session_id_is_strictly_alphanumeric_and_prompt_classifier_matches_openssh_prompts() {
    let (tx, _rx) = mpsc::channel();
    let plan = LaunchPlan {
        host_alias: "prod-bastion".to_owned(),
        ssh_config_path: None,
        ssh_binary: PathBuf::from("ssh"),
        host_password: None,
        key_passphrase: None,
    };
    let handle = AskpassServer::start_session(plan, tx).expect("start_session");
    assert_eq!(handle.session_id.len(), 32);
    assert!(
        handle
            .session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
        "session_id '{}' must match ^[A-Za-z0-9_-]{{32}}$",
        handle.session_id
    );

    assert_eq!(
        classify_ssh_prompt("Enter passphrase for key '/home/u/.ssh/id_ed25519':"),
        PromptClass::KeyPassphrase(Some("/home/u/.ssh/id_ed25519".to_owned()))
    );
    assert_eq!(
        classify_ssh_prompt("user@10.0.0.1's password:"),
        PromptClass::HostPassword
    );
    assert_eq!(
        classify_ssh_prompt("Are you sure you want to continue connecting (yes/no/[fingerprint])?"),
        PromptClass::HostKeyConfirm
    );
    assert_eq!(classify_ssh_prompt("Verification code:"), PromptClass::Otp);
    assert_eq!(
        classify_ssh_prompt("One-time password (OATH) for user:"),
        PromptClass::Otp
    );
    assert_eq!(
        classify_ssh_prompt("Unrecognized custom challenge:"),
        PromptClass::Unknown
    );
}

#[test]
fn stage1_pickup_ttl_expires_if_unclaimed() {
    let (tx, _rx) = mpsc::channel();
    let plan = LaunchPlan {
        host_alias: "prod-bastion".to_owned(),
        ssh_config_path: None,
        ssh_binary: compile_mock_ssh().clone(),
        host_password: None,
        key_passphrase: None,
    };

    let handle = AskpassServer::start_session_with_timeouts(
        plan,
        tx,
        Duration::from_millis(100),
        Duration::from_secs(5),
    )
    .expect("start_session_with_timeouts");

    thread::sleep(Duration::from_millis(220));

    let output = Command::new(connmgr_helper_bin())
        .arg("--launch-ssh")
        .arg(&handle.session_id)
        .output()
        .expect("run connmgr-helper");

    assert!(
        !output.status.success(),
        "expected --launch-ssh to fail after Stage 1 pickup TTL expired"
    );
}

#[test]
fn mock_ssh_askpass_vault_single_try_interactive_fallback_and_cancel() {
    let temp = TestDir::new("focus3");
    let mock_ssh = compile_mock_ssh().clone();

    // Sub-case A: Stored host_password -> 1 automatic try, 2nd prompt falls back to GUI,
    // host-key prompt goes to GUI Confirm(true) -> "yes", OTP prompt canceled -> immediate non-zero exit.
    {
        let log_path = temp.path().join("flow_a.log");
        let (prompt_tx, prompt_rx) = mpsc::channel::<InteractivePromptRequest>();
        let plan = LaunchPlan {
            host_alias: "prod-web".to_owned(),
            ssh_config_path: Some(temp.path().join("custom_ssh_config")),
            ssh_binary: mock_ssh.clone(),
            host_password: Some(SecretString::from("pw1")),
            key_passphrase: None,
        };

        let handle = AskpassServer::start_session(plan, prompt_tx).expect("start_session");

        let gui_thread = thread::spawn(move || {
            // Expect prompt #1 (from 2nd password attempt, since 1st was served from vault)
            let req1 = prompt_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("expected 2nd password prompt to reach GUI");
            assert_eq!(req1.kind, InteractivePromptKind::Password);
            assert!(req1.prompt_text.contains("password:"));
            req1.reply_tx
                .send(InteractivePromptResponse::Answer(SecretString::from("pw2")))
                .expect("send pw2");

            // Expect prompt #2 (host-key confirmation)
            let req2 = prompt_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("expected host-key prompt to reach GUI");
            assert_eq!(req2.kind, InteractivePromptKind::HostKeyConfirm);
            req2.reply_tx
                .send(InteractivePromptResponse::Confirm(true))
                .expect("send confirm true");

            // Expect prompt #3 (OTP -> Cancel)
            let req3 = prompt_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("expected OTP prompt to reach GUI");
            assert_eq!(req3.kind, InteractivePromptKind::Otp);
            req3.reply_tx
                .send(InteractivePromptResponse::Cancel)
                .expect("send cancel");

            // Ensure no extra unexpected prompts arrived
            assert!(
                prompt_rx.try_recv().is_err(),
                "unexpected extra prompt on prompt_rx"
            );
        });

        let start = Instant::now();
        let output = Command::new(connmgr_helper_bin())
            .arg("--launch-ssh")
            .arg(&handle.session_id)
            .env("MOCK_SSH_MODE", "full_flow")
            .env("MOCK_SSH_LOG", &log_path)
            .output()
            .expect("run connmgr-helper --launch-ssh");
        let elapsed = start.elapsed();

        gui_thread.join().expect("gui thread join");

        assert_eq!(
            output.status.code(),
            Some(255),
            "connmgr-helper should exit with mock_ssh's exit code (255), stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "cancel path should return promptly without hanging (took {elapsed:?})"
        );

        let log = fs::read_to_string(&log_path).expect("read flow_a.log");
        let expected_cfg = temp.path().join("custom_ssh_config");
        assert!(
            log.contains(&format!("ARGS=-F|{}|--|prod-web", expected_cfg.display())),
            "unexpected args in log:\n{log}"
        );
        assert!(log.contains("ENV_ASKPASS_SET=true"), "log:\n{log}");
        assert!(log.contains("ENV_ASKPASS_REQUIRE=force"), "log:\n{log}");
        assert!(log.contains("ENV_SESSION_SET=true"), "log:\n{log}");
        assert!(log.contains("STEP1=0:pw1"), "log:\n{log}");
        assert!(log.contains("STEP2=0:pw2"), "log:\n{log}");
        assert!(log.contains("STEP3=0:yes"), "log:\n{log}");
        assert!(
            log.lines()
                .any(|l| l.starts_with("STEP4=") && !l.starts_with("STEP4=0:")),
            "expected STEP4 non-zero exit on Cancel in log:\n{log}"
        );
    }

    // Sub-case B: Neither host_password nor key_passphrase -> SSH_ASKPASS_REQUIRE NOT set
    {
        let log_path = temp.path().join("flow_b.log");
        let (prompt_tx, _prompt_rx) = mpsc::channel();
        let plan = LaunchPlan {
            host_alias: "agent-host".to_owned(),
            ssh_config_path: None,
            ssh_binary: mock_ssh,
            host_password: None,
            key_passphrase: None,
        };

        let handle = AskpassServer::start_session(plan, prompt_tx).expect("start_session");
        let output = Command::new(connmgr_helper_bin())
            .arg("--launch-ssh")
            .arg(&handle.session_id)
            .env("MOCK_SSH_MODE", "env_only")
            .env("MOCK_SSH_LOG", &log_path)
            // Even if parent environment had SSH_ASKPASS_REQUIRE, it must NOT be set for child ssh!
            .env("SSH_ASKPASS_REQUIRE", "force")
            .output()
            .expect("run connmgr-helper --launch-ssh");

        assert!(output.status.success(), "expected exit 0");
        let log = fs::read_to_string(&log_path).expect("read flow_b.log");
        assert!(log.contains("ARGS=--|agent-host"), "log:\n{log}");
        assert!(
            log.contains("ENV_ASKPASS_REQUIRE=<unset>"),
            "SSH_ASKPASS_REQUIRE must not be set when vault has no secrets:\n{log}"
        );
        assert!(log.contains("ENV_SESSION_SET=false"), "log:\n{log}");
    }
}

#[test]
fn key_passphrase_single_try_then_interactive_fallback() {
    let temp = TestDir::new("key_pass");
    let log_path = temp.path().join("key.log");
    let mock_ssh = compile_mock_ssh().clone();
    let (prompt_tx, prompt_rx) = mpsc::channel();

    let plan = LaunchPlan {
        host_alias: "key-host".to_owned(),
        ssh_config_path: None,
        ssh_binary: mock_ssh,
        host_password: None,
        key_passphrase: Some(SecretString::from("keypass1")),
    };
    let handle = AskpassServer::start_session(plan, prompt_tx).expect("start_session");

    let gui = thread::spawn(move || {
        let req = prompt_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("2nd key passphrase prompt should fall back to GUI");
        assert_eq!(req.kind, InteractivePromptKind::Password);
        req.reply_tx
            .send(InteractivePromptResponse::Answer(SecretString::from(
                "keypass2",
            )))
            .expect("reply keypass2");
    });

    let output = Command::new(connmgr_helper_bin())
        .arg("--launch-ssh")
        .arg(&handle.session_id)
        .env("MOCK_SSH_MODE", "key_passphrase_retry")
        .env("MOCK_SSH_LOG", &log_path)
        .output()
        .expect("run connmgr-helper");

    gui.join().expect("join gui");
    assert!(output.status.success());

    let log = fs::read_to_string(&log_path).expect("read key.log");
    assert!(log.contains("KEY1=0:keypass1"), "log:\n{log}");
    assert!(log.contains("KEY2=0:keypass2"), "log:\n{log}");
}

#[test]
fn stage2_session_stays_alive_past_pickup_ttl_until_ssh_exits() {
    let temp = TestDir::new("stage2");
    let log_path = temp.path().join("stage2.log");
    let mock_ssh = compile_mock_ssh().clone();
    let (prompt_tx, _prompt_rx) = mpsc::channel();

    let plan = LaunchPlan {
        host_alias: "slow-jump".to_owned(),
        ssh_config_path: None,
        ssh_binary: mock_ssh,
        host_password: Some(SecretString::from("jump-pw")),
        key_passphrase: None,
    };

    // Short pickup TTL (150ms), longer auth TTL (3s).
    // mock_ssh sleeps 300ms (exceeding pickup TTL) before calling askpass, which must succeed!
    let handle = AskpassServer::start_session_with_timeouts(
        plan,
        prompt_tx,
        Duration::from_millis(150),
        Duration::from_secs(3),
    )
    .expect("start_session_with_timeouts");

    let output = Command::new(connmgr_helper_bin())
        .arg("--launch-ssh")
        .arg(&handle.session_id)
        .env("MOCK_SSH_MODE", "delayed_askpass")
        .env("MOCK_SSH_DELAY_MS", "300")
        .env("MOCK_SSH_LOG", &log_path)
        .output()
        .expect("run connmgr-helper");

    assert!(
        output.status.success(),
        "Stage 2 should stay alive beyond Stage 1 pickup TTL; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let log = fs::read_to_string(&log_path).expect("read stage2.log");
    assert!(log.contains("DELAYED=0:jump-pw"), "log:\n{log}");

    // Also verify a second --launch-ssh claim with the same session_id is rejected
    let second_claim = Command::new(connmgr_helper_bin())
        .arg("--launch-ssh")
        .arg(&handle.session_id)
        .output()
        .expect("second claim attempt");
    assert!(
        !second_claim.status.success(),
        "second claim for already-claimed/closed session must fail"
    );
}

#[test]
fn launch_plan_rejects_option_injection_and_control_chars() {
    let (tx, _rx) = mpsc::channel();
    for bad_alias in ["", "-oProxyCommand=evil", "host with space", "host\nnext"] {
        let plan = LaunchPlan {
            host_alias: bad_alias.to_owned(),
            ssh_config_path: None,
            ssh_binary: PathBuf::from("ssh"),
            host_password: None,
            key_passphrase: None,
        };
        let err = AskpassServer::start_session(plan, tx.clone())
            .err()
            .expect("expected InvalidPlan error");
        assert!(
            matches!(err, AskpassError::InvalidPlan(_)),
            "expected InvalidPlan for {bad_alias:?}, got {err:?}"
        );
    }

    // Also test connmgr-helper rejects malformed session_id characters
    let out = Command::new(connmgr_helper_bin())
        .arg("--launch-ssh")
        .arg("../not-valid-session-id")
        .output()
        .expect("run connmgr-helper with bad session_id");
    assert!(!out.status.success());

    // Keep SecretString import exercised cleanly
    let s = SecretString::from("ephemeral");
    assert_eq!(s.expose_secret(), "ephemeral");
}

#[cfg(unix)]
#[test]
fn unix_socket_and_runtime_dir_have_strict_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let (tx, _rx) = mpsc::channel();
    let plan = LaunchPlan {
        host_alias: "perm-check".to_owned(),
        ssh_config_path: None,
        ssh_binary: PathBuf::from("ssh"),
        host_password: None,
        key_passphrase: None,
    };
    let handle = AskpassServer::start_session(plan, tx).expect("start_session");
    let sock_path = Path::new(handle.ipc_addr());
    assert!(
        sock_path.exists(),
        "socket should exist at {}",
        sock_path.display()
    );

    let sock_mode = fs::metadata(sock_path)
        .expect("socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600, "socket mode must be 0600");

    let dir_mode = fs::metadata(sock_path.parent().expect("socket parent"))
        .expect("dir metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "runtime dir mode must be 0700");

    let sock_copy = sock_path.to_path_buf();
    drop(handle);
    // Give background thread a brief moment to remove socket on Drop
    for _ in 0..20 {
        if !sock_copy.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        !sock_copy.exists(),
        "socket should be cleaned up after handle drop"
    );
}

#[test]
fn stage2_auth_ttl_expires_after_claim() {
    let temp = TestDir::new("stage2_expire");
    let log_path = temp.path().join("expire.log");
    let mock_ssh = compile_mock_ssh().clone();
    let (prompt_tx, _prompt_rx) = mpsc::channel();

    let plan = LaunchPlan {
        host_alias: "expire-host".to_owned(),
        ssh_config_path: None,
        ssh_binary: mock_ssh,
        host_password: Some(SecretString::from("never-served")),
        key_passphrase: None,
    };

    let handle = AskpassServer::start_session_with_timeouts(
        plan,
        prompt_tx,
        Duration::from_secs(2),
        Duration::from_millis(120),
    )
    .expect("start_session_with_timeouts");

    let output = Command::new(connmgr_helper_bin())
        .arg("--launch-ssh")
        .arg(&handle.session_id)
        .env("MOCK_SSH_MODE", "delayed_askpass")
        .env("MOCK_SSH_DELAY_MS", "250")
        .env("MOCK_SSH_LOG", &log_path)
        .output()
        .expect("run connmgr-helper");

    assert!(
        !output.status.success(),
        "expected askpass to fail once Stage 2 auth_ttl expired"
    );
}

#[test]
fn askpass_rejects_wrong_token_and_handles_confirm_false() {
    let (prompt_tx, prompt_rx) = mpsc::channel();
    let plan = LaunchPlan {
        host_alias: "token-check".to_owned(),
        ssh_config_path: None,
        ssh_binary: PathBuf::from("ssh"),
        host_password: Some(SecretString::from("pw")),
        key_passphrase: None,
    };
    let handle = AskpassServer::start_session(plan, prompt_tx).expect("start_session");

    // Claim once via helper_client to enter Stage 2
    let claimed = askpass_core::helper_client::claim_launch(&handle.session_id).expect("claim");

    // Wrong askpass token must fail
    let wrong_out = Command::new(connmgr_helper_bin())
        .arg("user@host's password:")
        .env(
            "CONNMGR_ASKPASS_SESSION",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .env("CONNMGR_IPC_ADDR", &claimed.ipc_addr)
        .output()
        .expect("run connmgr-helper askpass with wrong token");
    assert!(!wrong_out.status.success());

    // Valid token + HostKeyConfirm + Confirm(false) must write "no\n" and exit 0
    let gui = thread::spawn(move || {
        let req = prompt_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("host key confirm");
        assert_eq!(req.kind, InteractivePromptKind::HostKeyConfirm);
        req.reply_tx
            .send(InteractivePromptResponse::Confirm(false))
            .expect("reply false");
    });

    let confirm_out = Command::new(connmgr_helper_bin())
        .arg("Are you sure you want to continue connecting (yes/no/[fingerprint])?")
        .env("CONNMGR_ASKPASS_SESSION", &claimed.askpass_token)
        .env("CONNMGR_IPC_ADDR", &claimed.ipc_addr)
        .output()
        .expect("run connmgr-helper askpass host key");

    gui.join().expect("join gui");
    assert!(confirm_out.status.success());
    assert_eq!(String::from_utf8_lossy(&confirm_out.stdout), "no\n");

    askpass_core::helper_client::notify_exit(
        &claimed.ipc_addr,
        &handle.session_id,
        &claimed.askpass_token,
        0,
    );
}

#[test]
fn prompt_classifier_uses_word_boundaries_for_otp_and_2fa() {
    for host_pw_prompt in [
        "rootpw@host's password:",
        "botpress@prod.internal's password:",
        "s2fa@bastion's password:",
        "otp@example.com's password:",
        "user@2fa.example.com's password:",
    ] {
        assert_eq!(
            classify_ssh_prompt(host_pw_prompt),
            PromptClass::HostPassword,
            "prompt {host_pw_prompt:?} must classify as HostPassword, not Otp"
        );
    }

    for otp_prompt in [
        "Enter OTP:",
        "OTP code for bastion:",
        "2FA verification:",
        "Enter 2FA token:",
        "Verification code:",
        "One-time password (OATH) for user:",
    ] {
        assert_eq!(
            classify_ssh_prompt(otp_prompt),
            PromptClass::Otp,
            "prompt {otp_prompt:?} must classify as Otp"
        );
    }
}
