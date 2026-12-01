//! Peer-authenticated local IPC and `SSH_ASKPASS` trampoline for `connmgr`.

mod ipc;

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rand::RngCore;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroize;

use crate::ipc::{IpcListener, IpcRequest, IpcResponse, IpcStream};

/// Stage 1 default pickup TTL: `connmgr-helper --launch-ssh` must claim within 30s.
pub const DEFAULT_PICKUP_TTL: Duration = Duration::from_secs(30);

/// Stage 2 default auth lifetime: stays open up to 5 minutes once claimed until `ssh` exits.
pub const DEFAULT_AUTH_TTL: Duration = Duration::from_secs(300);

const TOKEN_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
const ACCEPT_POLL_SLICE: Duration = Duration::from_millis(25);
const REPLY_POLL_SLICE: Duration = Duration::from_millis(25);

/// Launch configuration and optional vault secrets for a single SSH session.
#[derive(Debug)]
pub struct LaunchPlan {
    pub host_alias: String,
    pub ssh_config_path: Option<PathBuf>,
    pub ssh_binary: PathBuf,
    pub host_password: Option<SecretString>,
    pub key_passphrase: Option<SecretString>,
}

/// Classification of an interactive prompt forwarded to the GUI modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractivePromptKind {
    HostKeyConfirm,
    Password,
    Otp,
}

/// Interactive prompt forwarded from `connmgr-helper` to the GUI when no unused vault secret applies.
#[derive(Debug)]
pub struct InteractivePromptRequest {
    pub kind: InteractivePromptKind,
    pub prompt_text: String,
    pub reply_tx: std::sync::mpsc::SyncSender<InteractivePromptResponse>,
}

/// User response from the GUI interactive prompt modal.
#[derive(Debug)]
pub enum InteractivePromptResponse {
    Answer(SecretString),
    Confirm(bool),
    Cancel,
}

/// Coarse classification of an OpenSSH `$SSH_ASKPASS` prompt string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptClass {
    KeyPassphrase(Option<String>),
    HostPassword,
    HostKeyConfirm,
    Otp,
    Unknown,
}

/// Errors produced by `askpass-core` IPC, validation, and trampoline operations.
#[derive(Debug)]
pub enum AskpassError {
    /// Launch plan or session identifier failed validation.
    InvalidPlan(String),
    /// Peer UID / SID verification failed or socket directory permissions were unsafe.
    PeerAuthFailed(String),
    /// Session pickup or auth lifetime expired before completion.
    SessionExpired,
    /// Wire protocol framing or state error.
    Protocol(String),
    /// Transport-specific IPC setup or connection error.
    Ipc(String),
    /// Underlying OS I/O error.
    Io(std::io::Error),
}

impl fmt::Display for AskpassError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPlan(msg) => write!(f, "invalid launch plan: {msg}"),
            Self::PeerAuthFailed(msg) => write!(f, "IPC peer authentication failed: {msg}"),
            Self::SessionExpired => write!(f, "askpass session expired"),
            Self::Protocol(msg) => write!(f, "IPC protocol error: {msg}"),
            Self::Ipc(msg) => write!(f, "IPC transport error: {msg}"),
            Self::Io(err) => write!(f, "IPC I/O error: {err}"),
        }
    }
}

impl std::error::Error for AskpassError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for AskpassError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Handle to a running peer-authenticated IPC askpass session.
///
/// Dropping the handle gracefully shuts down the background IPC server and removes
/// any Unix socket file.
pub struct AskpassSessionHandle {
    pub session_id: String,
    ipc_addr: String,
    shutdown: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl AskpassSessionHandle {
    /// Returns the local IPC endpoint path/pipe name bound for this session.
    pub fn ipc_addr(&self) -> &str {
        &self.ipc_addr
    }

    /// Returns `true` once the session has exited, timed out, or been shut down.
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}

impl Drop for AskpassSessionHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Entry point for binding a two-stage peer-authenticated askpass IPC session.
pub struct AskpassServer;

impl AskpassServer {
    /// Starts an askpass IPC session with the default 30-second pickup TTL and 5-minute auth TTL.
    pub fn start_session(
        plan: LaunchPlan,
        prompt_tx: Sender<InteractivePromptRequest>,
    ) -> Result<AskpassSessionHandle, AskpassError> {
        Self::start_session_with_timeouts(plan, prompt_tx, DEFAULT_PICKUP_TTL, DEFAULT_AUTH_TTL)
    }

    /// Starts an askpass IPC session with custom Stage 1 pickup and Stage 2 auth timeouts.
    pub fn start_session_with_timeouts(
        plan: LaunchPlan,
        prompt_tx: Sender<InteractivePromptRequest>,
        pickup_ttl: Duration,
        auth_ttl: Duration,
    ) -> Result<AskpassSessionHandle, AskpassError> {
        validate_launch_plan(&plan)?;

        let session_id = generate_token_32();
        let askpass_token = generate_token_32();
        let ipc_addr = ipc::ipc_addr_for_session(&session_id)?;
        let listener = IpcListener::bind(&ipc_addr)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));

        let state = Arc::new(Mutex::new(SessionState {
            host_alias: plan.host_alias,
            ssh_config_path: plan.ssh_config_path,
            ssh_binary: plan.ssh_binary,
            host_password: plan.host_password,
            key_passphrase: plan.key_passphrase,
            session_id: session_id.clone(),
            askpass_token,
            ipc_addr: ipc_addr.clone(),
            claimed: false,
            auth_deadline: None,
        }));

        let shutdown_bg = Arc::clone(&shutdown);
        let finished_bg = Arc::clone(&finished);

        let thread = thread::spawn(move || {
            run_session_loop(
                listener,
                state,
                prompt_tx,
                pickup_ttl,
                auth_ttl,
                shutdown_bg,
                finished_bg,
            );
        });

        Ok(AskpassSessionHandle {
            session_id,
            ipc_addr,
            shutdown,
            finished,
            thread: Some(thread),
        })
    }
}

struct SessionState {
    host_alias: String,
    ssh_config_path: Option<PathBuf>,
    ssh_binary: PathBuf,
    host_password: Option<SecretString>,
    key_passphrase: Option<SecretString>,
    session_id: String,
    askpass_token: String,
    ipc_addr: String,
    claimed: bool,
    auth_deadline: Option<Instant>,
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.askpass_token.zeroize();
    }
}

fn run_session_loop(
    listener: IpcListener,
    state: Arc<Mutex<SessionState>>,
    prompt_tx: Sender<InteractivePromptRequest>,
    pickup_ttl: Duration,
    auth_ttl: Duration,
    shutdown: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
) {
    let pickup_deadline = Instant::now() + pickup_ttl;
    let mut workers: Vec<JoinHandle<()>> = Vec::new();

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }

        let now = Instant::now();
        let active_deadline = {
            let guard = state.lock().expect("session mutex poisoned");
            if guard.claimed {
                guard.auth_deadline.unwrap_or(now)
            } else {
                pickup_deadline
            }
        };

        if now >= active_deadline {
            shutdown.store(true, Ordering::Release);
            break;
        }

        let wait = active_deadline
            .saturating_duration_since(now)
            .min(ACCEPT_POLL_SLICE);
        match listener.accept_timeout(wait) {
            Ok(Some(stream)) => {
                let state_clone = Arc::clone(&state);
                let prompt_tx_clone = prompt_tx.clone();
                let shutdown_clone = Arc::clone(&shutdown);
                let worker = thread::spawn(move || {
                    handle_connection(
                        stream,
                        state_clone,
                        prompt_tx_clone,
                        pickup_deadline,
                        auth_ttl,
                        shutdown_clone,
                    );
                });
                workers.push(worker);
            }
            Ok(None) => {}
            Err(_) => {
                // Reject unauthenticated/broken client attempts without tearing down a live session.
            }
        }
    }

    for worker in workers {
        let _ = worker.join();
    }
    finished.store(true, Ordering::Release);
}

fn handle_connection(
    mut stream: IpcStream,
    state: Arc<Mutex<SessionState>>,
    prompt_tx: Sender<InteractivePromptRequest>,
    pickup_deadline: Instant,
    auth_ttl: Duration,
    shutdown: Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let req: IpcRequest = match ipc::read_frame(&mut stream) {
        Ok(req) => req,
        Err(_) => return,
    };

    let response = match req {
        IpcRequest::ClaimLaunch { session_id } => {
            let mut guard = state.lock().expect("session mutex poisoned");
            let now = Instant::now();
            if !constant_time_eq(session_id.as_bytes(), guard.session_id.as_bytes()) {
                IpcResponse::Error {
                    message: "session_id mismatch".to_owned(),
                }
            } else if guard.claimed {
                IpcResponse::Error {
                    message: "launch descriptor already claimed".to_owned(),
                }
            } else if now >= pickup_deadline || shutdown.load(Ordering::Acquire) {
                IpcResponse::Error {
                    message: "launch pickup TTL expired".to_owned(),
                }
            } else {
                guard.claimed = true;
                guard.auth_deadline = Some(now + auth_ttl);
                IpcResponse::LaunchDescriptor {
                    host_alias: guard.host_alias.clone(),
                    ssh_config_path: guard.ssh_config_path.clone(),
                    ssh_binary: guard.ssh_binary.clone(),
                    has_host_password: guard.host_password.is_some(),
                    has_key_passphrase: guard.key_passphrase.is_some(),
                    askpass_token: guard.askpass_token.clone(),
                    ipc_addr: guard.ipc_addr.clone(),
                }
            }
        }
        IpcRequest::Askpass {
            mut askpass_token,
            prompt,
        } => {
            let auth_check = {
                let mut guard = state.lock().expect("session mutex poisoned");
                let now = Instant::now();
                let valid_token =
                    constant_time_eq(askpass_token.as_bytes(), guard.askpass_token.as_bytes());
                askpass_token.zeroize();

                if !guard.claimed || !valid_token {
                    Err(IpcResponse::Error {
                        message: "unauthorized askpass session token".to_owned(),
                    })
                } else if guard.auth_deadline.is_none_or(|d| now >= d)
                    || shutdown.load(Ordering::Acquire)
                {
                    Err(IpcResponse::AskpassCancel)
                } else {
                    let deadline = guard.auth_deadline.unwrap_or(now);
                    let class = classify_ssh_prompt(&prompt);
                    let vault_secret = match &class {
                        PromptClass::KeyPassphrase(_) => guard.key_passphrase.take(),
                        PromptClass::HostPassword => guard.host_password.take(),
                        PromptClass::HostKeyConfirm | PromptClass::Otp | PromptClass::Unknown => {
                            None
                        }
                    };
                    Ok((class, vault_secret, deadline))
                }
            };

            match auth_check {
                Err(resp) => resp,
                Ok((_class, Some(secret), _deadline)) => IpcResponse::AskpassAnswer {
                    answer: secret.expose_secret().to_owned(),
                },
                Ok((class, None, deadline)) => {
                    let kind = match class {
                        PromptClass::HostKeyConfirm => InteractivePromptKind::HostKeyConfirm,
                        PromptClass::Otp => InteractivePromptKind::Otp,
                        PromptClass::KeyPassphrase(_)
                        | PromptClass::HostPassword
                        | PromptClass::Unknown => InteractivePromptKind::Password,
                    };
                    forward_interactive_prompt(&prompt_tx, kind, prompt, deadline, &shutdown)
                }
            }
        }
        IpcRequest::NotifyExit {
            session_id,
            mut askpass_token,
            exit_code: _,
        } => {
            let valid = {
                let guard = state.lock().expect("session mutex poisoned");
                let ok = constant_time_eq(session_id.as_bytes(), guard.session_id.as_bytes())
                    && constant_time_eq(askpass_token.as_bytes(), guard.askpass_token.as_bytes());
                askpass_token.zeroize();
                ok
            };
            if valid {
                shutdown.store(true, Ordering::Release);
                IpcResponse::Ack
            } else {
                IpcResponse::Error {
                    message: "unauthorized exit notification".to_owned(),
                }
            }
        }
    };

    let mut response = response;
    let _ = ipc::write_frame(&mut stream, &response);
    if let IpcResponse::AskpassAnswer { ref mut answer } = response {
        answer.zeroize();
    }
    if let IpcResponse::LaunchDescriptor {
        ref mut askpass_token,
        ..
    } = response
    {
        askpass_token.zeroize();
    }
}

fn forward_interactive_prompt(
    prompt_tx: &Sender<InteractivePromptRequest>,
    kind: InteractivePromptKind,
    prompt_text: String,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> IpcResponse {
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    let req = InteractivePromptRequest {
        kind,
        prompt_text,
        reply_tx,
    };
    if prompt_tx.send(req).is_err() {
        return IpcResponse::AskpassCancel;
    }

    loop {
        if shutdown.load(Ordering::Acquire) {
            return IpcResponse::AskpassCancel;
        }
        let now = Instant::now();
        if now >= deadline {
            return IpcResponse::AskpassCancel;
        }
        let wait = deadline
            .saturating_duration_since(now)
            .min(REPLY_POLL_SLICE);
        match reply_rx.recv_timeout(wait) {
            Ok(InteractivePromptResponse::Answer(secret)) => {
                return IpcResponse::AskpassAnswer {
                    answer: secret.expose_secret().to_owned(),
                };
            }
            Ok(InteractivePromptResponse::Confirm(true)) => {
                return IpcResponse::AskpassAnswer {
                    answer: "yes".to_owned(),
                };
            }
            Ok(InteractivePromptResponse::Confirm(false)) => {
                return IpcResponse::AskpassAnswer {
                    answer: "no".to_owned(),
                };
            }
            Ok(InteractivePromptResponse::Cancel) | Err(RecvTimeoutError::Disconnected) => {
                return IpcResponse::AskpassCancel;
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Classifies an OpenSSH `$SSH_ASKPASS` prompt string into a [`PromptClass`].
pub fn classify_ssh_prompt(prompt: &str) -> PromptClass {
    let trimmed = prompt.trim();
    let lower = trimmed.to_ascii_lowercase();

    if (lower.contains("continue connecting")
        && (lower.contains("yes/no") || lower.contains("fingerprint")))
        || (lower.contains("host key") && lower.contains("yes/no"))
    {
        return PromptClass::HostKeyConfirm;
    }

    if lower.contains("passphrase for key") || lower.starts_with("enter passphrase") {
        return PromptClass::KeyPassphrase(extract_key_path(trimmed));
    }

    if lower.contains("'s password:") {
        return PromptClass::HostPassword;
    }

    if lower.contains("verification code")
        || lower.contains("one-time password")
        || contains_ascii_word(&lower, "otp")
        || lower.contains("two-factor")
        || contains_ascii_word(&lower, "2fa")
        || lower.contains("passcode")
        || lower.contains("security code")
        || lower.contains("authenticator")
    {
        return PromptClass::Otp;
    }

    if lower.ends_with("password:") || lower.contains("password for ") || lower == "password" {
        return PromptClass::HostPassword;
    }

    PromptClass::Unknown
}

fn contains_ascii_word(haystack: &str, word: &str) -> bool {
    haystack.match_indices(word).any(|(idx, _)| {
        let before_ok = haystack[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let end = idx + word.len();
        let after_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        before_ok && after_ok
    })
}

fn extract_key_path(prompt: &str) -> Option<String> {
    let lower = prompt.to_ascii_lowercase();
    let marker = "for key ";
    let idx = lower.find(marker)?;
    let rest = prompt[idx + marker.len()..].trim_start();
    if let Some(after_quote) = rest.strip_prefix('\'') {
        let end = after_quote.find('\'')?;
        let path = &after_quote[..end];
        return (!path.is_empty()).then(|| path.to_owned());
    }
    if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"')?;
        let path = &after_quote[..end];
        return (!path.is_empty()).then(|| path.to_owned());
    }
    let path = rest.split(':').next().unwrap_or("").trim();
    (!path.is_empty()).then(|| path.to_owned())
}

/// Validates that `id` matches `^[A-Za-z0-9_-]{32}$`.
pub fn is_valid_session_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validates a host alias against option injection (`-...`), whitespace, and control chars.
pub fn validate_host_alias(alias: &str) -> Result<(), AskpassError> {
    if alias.is_empty()
        || alias.starts_with('-')
        || alias.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AskpassError::InvalidPlan(format!(
            "invalid host alias '{alias}'"
        )));
    }
    Ok(())
}

fn validate_launch_plan(plan: &LaunchPlan) -> Result<(), AskpassError> {
    validate_host_alias(&plan.host_alias)?;
    if plan.ssh_binary.as_os_str().is_empty()
        || plan
            .ssh_binary
            .to_string_lossy()
            .chars()
            .any(char::is_control)
    {
        return Err(AskpassError::InvalidPlan(
            "invalid ssh binary path".to_owned(),
        ));
    }
    if let Some(cfg) = &plan.ssh_config_path
        && (cfg.as_os_str().is_empty() || cfg.to_string_lossy().chars().any(char::is_control))
    {
        return Err(AskpassError::InvalidPlan(
            "invalid ssh config path".to_owned(),
        ));
    }
    Ok(())
}

fn generate_token_32() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(TOKEN_ALPHABET[(b & 0x3f) as usize] as char);
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Internal trampoline client helpers used by the `connmgr-helper` companion binary.
#[doc(hidden)]
pub mod helper_client {
    use std::path::PathBuf;

    use zeroize::Zeroize;

    use crate::AskpassError;
    use crate::ipc::{self, IpcRequest, IpcResponse};

    /// Launch descriptor claimed by `connmgr-helper --launch-ssh <session_id>`.
    pub struct ClaimedLaunch {
        pub host_alias: String,
        pub ssh_config_path: Option<PathBuf>,
        pub ssh_binary: PathBuf,
        pub has_host_password: bool,
        pub has_key_passphrase: bool,
        pub askpass_token: String,
        pub ipc_addr: String,
    }

    impl Drop for ClaimedLaunch {
        fn drop(&mut self) {
            self.askpass_token.zeroize();
        }
    }

    /// Outcome of a single `$SSH_ASKPASS` IPC lookup.
    pub enum AskpassOutcome {
        Answer(String),
        Cancel,
    }

    /// Claims the launch descriptor for `session_id` over the deterministic peer-auth IPC endpoint.
    pub fn claim_launch(session_id: &str) -> Result<ClaimedLaunch, AskpassError> {
        let addr = ipc::ipc_addr_for_session(session_id)?;
        let resp = ipc::send_request(
            &addr,
            &IpcRequest::ClaimLaunch {
                session_id: session_id.to_owned(),
            },
        )?;
        match resp {
            IpcResponse::LaunchDescriptor {
                host_alias,
                ssh_config_path,
                ssh_binary,
                has_host_password,
                has_key_passphrase,
                askpass_token,
                ipc_addr,
            } => Ok(ClaimedLaunch {
                host_alias,
                ssh_config_path,
                ssh_binary,
                has_host_password,
                has_key_passphrase,
                askpass_token,
                ipc_addr,
            }),
            IpcResponse::Error { message } => Err(AskpassError::Protocol(message)),
            _ => Err(AskpassError::Protocol(
                "unexpected IPC response to ClaimLaunch".to_owned(),
            )),
        }
    }

    /// Queries the IPC server for an `$SSH_ASKPASS` prompt response.
    pub fn request_askpass(
        ipc_addr: &str,
        askpass_token: &str,
        prompt: &str,
    ) -> Result<AskpassOutcome, AskpassError> {
        let resp = ipc::send_request(
            ipc_addr,
            &IpcRequest::Askpass {
                askpass_token: askpass_token.to_owned(),
                prompt: prompt.to_owned(),
            },
        )?;
        match resp {
            IpcResponse::AskpassAnswer { answer } => Ok(AskpassOutcome::Answer(answer)),
            IpcResponse::AskpassCancel => Ok(AskpassOutcome::Cancel),
            IpcResponse::Error { message } => Err(AskpassError::Protocol(message)),
            _ => Err(AskpassError::Protocol(
                "unexpected IPC response to Askpass".to_owned(),
            )),
        }
    }

    /// Best-effort notification to close the Stage 2 IPC session once `ssh` terminates.
    pub fn notify_exit(ipc_addr: &str, session_id: &str, askpass_token: &str, exit_code: i32) {
        let _ = ipc::send_request(
            ipc_addr,
            &IpcRequest::NotifyExit {
                session_id: session_id.to_owned(),
                askpass_token: askpass_token.to_owned(),
                exit_code,
            },
        );
    }
}
