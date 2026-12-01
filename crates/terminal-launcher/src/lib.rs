//! Cross-platform external terminal detection and injection-safe launch commands.

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

/// Supported built-in external terminal presets across Linux, macOS, and Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TerminalPreset {
    Ghostty,
    Kitty,
    Alacritty,
    WezTerm,
    GnomeTerminal,
    GnomeConsole,
    Ptyxis,
    Konsole,
    Xfce4Terminal,
    Foot,
    Tilix,
    Terminator,
    Xterm,
    MacOsTerminalApp,
    MacOsITerm2,
    MacOsWarp,
    WindowsTerminal,
    PowerShellCore,
    WindowsPowerShell,
    Cmd,
}

impl TerminalPreset {
    /// Human-readable terminal name for UI labels and diagnostics.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Ghostty => "Ghostty",
            Self::Kitty => "Kitty",
            Self::Alacritty => "Alacritty",
            Self::WezTerm => "WezTerm",
            Self::GnomeTerminal => "GNOME Terminal",
            Self::GnomeConsole => "GNOME Console (kgx)",
            Self::Ptyxis => "Ptyxis",
            Self::Konsole => "Konsole",
            Self::Xfce4Terminal => "Xfce Terminal",
            Self::Foot => "foot",
            Self::Tilix => "Tilix",
            Self::Terminator => "Terminator",
            Self::Xterm => "xterm",
            Self::MacOsTerminalApp => "Terminal.app",
            Self::MacOsITerm2 => "iTerm2",
            Self::MacOsWarp => "Warp",
            Self::WindowsTerminal => "Windows Terminal",
            Self::PowerShellCore => "PowerShell 7 (pwsh)",
            Self::WindowsPowerShell => "Windows PowerShell",
            Self::Cmd => "Command Prompt (cmd.exe)",
        }
    }

    fn program_name(self) -> &'static str {
        match self {
            Self::Ghostty => "ghostty",
            Self::Kitty => "kitty",
            Self::Alacritty => "alacritty",
            Self::WezTerm => "wezterm",
            Self::GnomeTerminal => "gnome-terminal",
            Self::GnomeConsole => "kgx",
            Self::Ptyxis => "ptyxis",
            Self::Konsole => "konsole",
            Self::Xfce4Terminal => "xfce4-terminal",
            Self::Foot => "foot",
            Self::Tilix => "tilix",
            Self::Terminator => "terminator",
            Self::Xterm => "xterm",
            Self::MacOsTerminalApp | Self::MacOsITerm2 => "osascript",
            Self::MacOsWarp => "open",
            Self::WindowsTerminal => "wt.exe",
            Self::PowerShellCore => "pwsh.exe",
            Self::WindowsPowerShell => "powershell.exe",
            Self::Cmd => "cmd.exe",
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    fn from_linux_binary_name(name: &str) -> Option<Self> {
        match name {
            "ghostty" => Some(Self::Ghostty),
            "kitty" => Some(Self::Kitty),
            "alacritty" => Some(Self::Alacritty),
            "wezterm" => Some(Self::WezTerm),
            "gnome-terminal" => Some(Self::GnomeTerminal),
            "kgx" => Some(Self::GnomeConsole),
            "ptyxis" => Some(Self::Ptyxis),
            "konsole" => Some(Self::Konsole),
            "xfce4-terminal" => Some(Self::Xfce4Terminal),
            "foot" => Some(Self::Foot),
            "tilix" => Some(Self::Tilix),
            "terminator" => Some(Self::Terminator),
            "xterm" => Some(Self::Xterm),
            _ => None,
        }
    }
}

/// An installed external terminal detected on the current system with its resolved path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedTerminal {
    pub preset: TerminalPreset,
    pub display_name: &'static str,
    pub executable_path: PathBuf,
}

/// User-configured terminal selection mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TerminalConfig {
    /// Automatically detect the best available terminal on the current OS.
    #[default]
    Auto,
    /// Use a specific built-in terminal preset.
    Preset(TerminalPreset),
    /// Use a custom terminal executable and argument template (`{exe}`, `{args}`, `{session_id}`).
    Custom {
        executable: PathBuf,
        args: Vec<String>,
    },
}

/// Concrete, shell-free external terminal invocation ready to be spawned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
}

/// Errors returned during terminal detection, preflight checks, command building, or spawning.
#[derive(Debug)]
pub enum LaunchError {
    InvalidSessionId,
    MissingSshBinary(PathBuf),
    NoTerminalDetected,
    MissingTerminalBinary(PathBuf),
    SpawnFailed(io::Error),
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSessionId => write!(f, "invalid SSH launch session identifier"),
            Self::MissingSshBinary(path) => {
                write!(f, "SSH executable not found: {}", path.display())
            }
            Self::NoTerminalDetected => {
                write!(f, "no supported external terminal emulator detected")
            }
            Self::MissingTerminalBinary(path) => {
                write!(f, "terminal executable not found: {}", path.display())
            }
            Self::SpawnFailed(err) => write!(f, "failed to spawn external terminal: {err}"),
        }
    }
}

impl std::error::Error for LaunchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SpawnFailed(err) => Some(err),
            _ => None,
        }
    }
}

/// Validates that `id` strictly matches `^[A-Za-z0-9_-]{32}$`.
pub fn is_valid_session_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Cross-platform terminal detector, preflight validator, and command spawner.
pub struct TerminalLauncher;

impl TerminalLauncher {
    /// Detects installed terminals on the current OS in priority order with resolved paths.
    pub fn detect_installed() -> Vec<DetectedTerminal> {
        let path_env = std::env::var_os("PATH");
        let terminal_env = std::env::var_os("TERMINAL");
        let home_env = std::env::var_os("HOME");
        detect_installed_with_env(
            path_env.as_deref(),
            terminal_env.as_deref(),
            home_env.as_deref(),
        )
    }

    /// Detects installed terminal presets on the current OS in priority order.
    pub fn detect_available() -> Vec<TerminalPreset> {
        Self::detect_installed()
            .into_iter()
            .map(|d| d.preset)
            .collect()
    }

    /// Locates the `connmgr-helper` binary adjacent to `std::env::current_exe()`,
    /// falling back to the parent directory when running tests from `target/<profile>/deps/`.
    pub fn resolve_helper_exe() -> Result<PathBuf, LaunchError> {
        let current = std::env::current_exe().map_err(LaunchError::SpawnFailed)?;
        resolve_helper_exe_near(&current)
    }

    /// Validates that both `ssh_bin` and the configured terminal are available before creating an IPC session.
    pub fn preflight(ssh_bin: &Path, config: &TerminalConfig) -> Result<(), LaunchError> {
        let path_env = std::env::var_os("PATH");
        let terminal_env = std::env::var_os("TERMINAL");
        let home_env = std::env::var_os("HOME");
        preflight_with_env(
            ssh_bin,
            config,
            path_env.as_deref(),
            terminal_env.as_deref(),
            home_env.as_deref(),
        )
    }

    /// Builds an injection-safe `LaunchCommand` invoking `<helper_exe> --launch-ssh <session_id>`.
    pub fn build_command(
        config: &TerminalConfig,
        helper_exe: &Path,
        session_id: &str,
    ) -> Result<LaunchCommand, LaunchError> {
        let path_env = std::env::var_os("PATH");
        let terminal_env = std::env::var_os("TERMINAL");
        let home_env = std::env::var_os("HOME");
        build_command_with_env(
            config,
            helper_exe,
            session_id,
            path_env.as_deref(),
            terminal_env.as_deref(),
            home_env.as_deref(),
        )
    }

    /// Spawns a prepared `LaunchCommand` directly via `std::process::Command` without invoking a shell.
    pub fn spawn(cmd: &LaunchCommand) -> Result<(), LaunchError> {
        if cmd.program.as_os_str().is_empty() || contains_control_chars(&cmd.program) {
            return Err(LaunchError::MissingTerminalBinary(cmd.program.clone()));
        }

        let mut process = Command::new(&cmd.program);
        process
            .args(&cmd.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
            process.creation_flags(CREATE_NEW_CONSOLE);
        }

        process
            .spawn()
            .map(|_| ())
            .map_err(LaunchError::SpawnFailed)
    }
}

fn helper_binary_name() -> &'static str {
    if cfg!(windows) {
        "connmgr-helper.exe"
    } else {
        "connmgr-helper"
    }
}

fn resolve_helper_exe_near(current_exe: &Path) -> Result<PathBuf, LaunchError> {
    let helper_name = helper_binary_name();
    let Some(dir) = current_exe.parent() else {
        return Err(LaunchError::SpawnFailed(io::Error::new(
            io::ErrorKind::NotFound,
            "current executable has no parent directory",
        )));
    };

    let candidate = dir.join(helper_name);
    if is_executable_file(&candidate) {
        return Ok(candidate);
    }

    if dir.file_name() == Some(OsStr::new("deps"))
        && let Some(parent_dir) = dir.parent()
    {
        let fallback = parent_dir.join(helper_name);
        if is_executable_file(&fallback) {
            return Ok(fallback);
        }
    }

    Err(LaunchError::SpawnFailed(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "helper executable '{helper_name}' not found near {}",
            current_exe.display()
        ),
    )))
}

fn contains_control_chars(path: &Path) -> bool {
    path.to_string_lossy().chars().any(char::is_control)
}

fn str_contains_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn has_path_separator(path: &Path) -> bool {
    path.is_absolute() || path.components().count() > 1
}

fn resolve_executable(program: &Path, path_env: Option<&OsStr>) -> Option<PathBuf> {
    if program.as_os_str().is_empty() || contains_control_chars(program) {
        return None;
    }

    if has_path_separator(program) {
        return resolve_direct_file(program);
    }

    let path_var = path_env?;
    for dir in std::env::split_paths(path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(program);
        if let Some(found) = resolve_direct_file(&candidate) {
            return Some(found);
        }
    }

    None
}

fn resolve_direct_file(candidate: &Path) -> Option<PathBuf> {
    if is_executable_file(candidate) {
        return Some(candidate.to_path_buf());
    }

    #[cfg(windows)]
    if candidate.extension().is_none() {
        let pathext = std::env::var_os("PATHEXT").unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".into());
        for ext in pathext.to_string_lossy().split(';') {
            let trimmed = ext.trim();
            if trimmed.is_empty() {
                continue;
            }
            let suffix = trimmed.strip_prefix('.').unwrap_or(trimmed);
            let with_ext = candidate.with_extension(suffix);
            if is_executable_file(&with_ext) {
                return Some(with_ext);
            }
        }
    }

    None
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const LINUX_DETECTION_ORDER: [TerminalPreset; 13] = [
    TerminalPreset::Ghostty,
    TerminalPreset::Kitty,
    TerminalPreset::Alacritty,
    TerminalPreset::WezTerm,
    TerminalPreset::GnomeTerminal,
    TerminalPreset::GnomeConsole,
    TerminalPreset::Ptyxis,
    TerminalPreset::Konsole,
    TerminalPreset::Xfce4Terminal,
    TerminalPreset::Foot,
    TerminalPreset::Tilix,
    TerminalPreset::Terminator,
    TerminalPreset::Xterm,
];

#[cfg(target_os = "macos")]
const MACOS_DETECTION_ORDER: [TerminalPreset; 7] = [
    TerminalPreset::MacOsTerminalApp,
    TerminalPreset::MacOsITerm2,
    TerminalPreset::Ghostty,
    TerminalPreset::WezTerm,
    TerminalPreset::Alacritty,
    TerminalPreset::Kitty,
    TerminalPreset::MacOsWarp,
];

#[cfg(target_os = "windows")]
const WINDOWS_DETECTION_ORDER: [TerminalPreset; 4] = [
    TerminalPreset::WindowsTerminal,
    TerminalPreset::PowerShellCore,
    TerminalPreset::WindowsPowerShell,
    TerminalPreset::Cmd,
];

enum AutoTarget {
    Preset(TerminalPreset, PathBuf),
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    CustomTerminalEnv(PathBuf),
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn resolve_terminal_env_override(
    terminal_env: Option<&OsStr>,
    path_env: Option<&OsStr>,
) -> Option<AutoTarget> {
    let raw = terminal_env?;
    if raw.is_empty() {
        return None;
    }
    let path = Path::new(raw);
    let resolved = resolve_executable(path, path_env)?;
    if let Some(name) = resolved.file_name().and_then(OsStr::to_str)
        && let Some(preset) = TerminalPreset::from_linux_binary_name(name)
    {
        return Some(AutoTarget::Preset(preset, resolved));
    }
    Some(AutoTarget::CustomTerminalEnv(resolved))
}

fn detect_installed_with_env(
    path_env: Option<&OsStr>,
    terminal_env: Option<&OsStr>,
    home_env: Option<&OsStr>,
) -> Vec<DetectedTerminal> {
    #[cfg(target_os = "macos")]
    {
        let _ = terminal_env;
        MACOS_DETECTION_ORDER
            .into_iter()
            .filter_map(|preset| {
                resolve_preset_path(preset, path_env, home_env).map(|executable_path| {
                    DetectedTerminal {
                        preset,
                        display_name: preset.display_name(),
                        executable_path,
                    }
                })
            })
            .collect()
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (terminal_env, home_env);
        WINDOWS_DETECTION_ORDER
            .into_iter()
            .filter_map(|preset| {
                resolve_preset_path(preset, path_env, None).map(|executable_path| {
                    DetectedTerminal {
                        preset,
                        display_name: preset.display_name(),
                        executable_path,
                    }
                })
            })
            .collect()
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = home_env;
        detect_linux_installed(path_env, terminal_env)
    }
}

#[cfg(test)]
fn detect_available_with_env(
    path_env: Option<&OsStr>,
    terminal_env: Option<&OsStr>,
    home_env: Option<&OsStr>,
) -> Vec<TerminalPreset> {
    detect_installed_with_env(path_env, terminal_env, home_env)
        .into_iter()
        .map(|d| d.preset)
        .collect()
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn detect_linux_installed(
    path_env: Option<&OsStr>,
    terminal_env: Option<&OsStr>,
) -> Vec<DetectedTerminal> {
    let mut detected = Vec::new();
    if let Some(AutoTarget::Preset(preset, executable_path)) =
        resolve_terminal_env_override(terminal_env, path_env)
    {
        detected.push(DetectedTerminal {
            preset,
            display_name: preset.display_name(),
            executable_path,
        });
    }

    for preset in LINUX_DETECTION_ORDER {
        if !detected.iter().any(|d| d.preset == preset)
            && let Some(executable_path) = resolve_preset_path(preset, path_env, None)
        {
            detected.push(DetectedTerminal {
                preset,
                display_name: preset.display_name(),
                executable_path,
            });
        }
    }
    detected
}

fn resolve_auto_target(
    path_env: Option<&OsStr>,
    terminal_env: Option<&OsStr>,
    home_env: Option<&OsStr>,
) -> Option<AutoTarget> {
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    if let Some(target) = resolve_terminal_env_override(terminal_env, path_env) {
        return Some(target);
    }

    detect_installed_with_env(path_env, terminal_env, home_env)
        .into_iter()
        .next()
        .map(|d| AutoTarget::Preset(d.preset, d.executable_path))
}

fn resolve_preset_path(
    preset: TerminalPreset,
    path_env: Option<&OsStr>,
    home_env: Option<&OsStr>,
) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        match preset {
            TerminalPreset::MacOsTerminalApp => {
                resolve_executable(Path::new("osascript"), path_env)?;
                macos_app_path("Terminal.app", home_env)
            }
            TerminalPreset::MacOsITerm2 => {
                resolve_executable(Path::new("osascript"), path_env)?;
                macos_app_path("iTerm.app", home_env)
            }
            TerminalPreset::MacOsWarp => {
                resolve_executable(Path::new("open"), path_env)?;
                macos_app_path("Warp.app", home_env)
            }
            TerminalPreset::Ghostty
            | TerminalPreset::Kitty
            | TerminalPreset::Alacritty
            | TerminalPreset::WezTerm => resolve_macos_preset_binary(preset, path_env, home_env),
            _ => resolve_executable(Path::new(preset.program_name()), path_env),
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = home_env;
        resolve_executable(Path::new(preset.program_name()), path_env)
    }
}

fn is_preset_available(
    preset: TerminalPreset,
    path_env: Option<&OsStr>,
    home_env: Option<&OsStr>,
) -> bool {
    resolve_preset_path(preset, path_env, home_env).is_some()
}

#[cfg(target_os = "macos")]
fn macos_app_path(bundle_name: &str, home_env: Option<&OsStr>) -> Option<PathBuf> {
    let candidates = [
        Path::new("/System/Applications").join(bundle_name),
        Path::new("/System/Applications/Utilities").join(bundle_name),
        Path::new("/Applications").join(bundle_name),
        Path::new("/Applications/Utilities").join(bundle_name),
    ];
    for candidate in candidates {
        if candidate.is_dir() {
            return Some(candidate);
        }
    }
    if let Some(home) = home_env {
        let user_app = Path::new(home).join("Applications").join(bundle_name);
        if user_app.is_dir() {
            return Some(user_app);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn resolve_macos_preset_binary(
    preset: TerminalPreset,
    path_env: Option<&OsStr>,
    home_env: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(found) = resolve_executable(Path::new(preset.program_name()), path_env) {
        return Some(found);
    }

    let (bundle, bin) = match preset {
        TerminalPreset::Ghostty => ("Ghostty.app", "ghostty"),
        TerminalPreset::Kitty => ("kitty.app", "kitty"),
        TerminalPreset::Alacritty => ("Alacritty.app", "alacritty"),
        TerminalPreset::WezTerm => ("WezTerm.app", "wezterm"),
        _ => return None,
    };

    let root_bin = Path::new("/Applications")
        .join(bundle)
        .join("Contents/MacOS")
        .join(bin);
    if is_executable_file(&root_bin) {
        return Some(root_bin);
    }
    if let Some(home) = home_env {
        let user_bin = Path::new(home)
            .join("Applications")
            .join(bundle)
            .join("Contents/MacOS")
            .join(bin);
        if is_executable_file(&user_bin) {
            return Some(user_bin);
        }
    }
    None
}

fn validate_custom_config(executable: &Path, args: &[String]) -> Result<(), LaunchError> {
    if executable.as_os_str().is_empty()
        || contains_control_chars(executable)
        || args.is_empty()
        || args.iter().any(|a| str_contains_control_chars(a))
    {
        return Err(LaunchError::MissingTerminalBinary(executable.to_path_buf()));
    }
    Ok(())
}

fn preflight_with_env(
    ssh_bin: &Path,
    config: &TerminalConfig,
    path_env: Option<&OsStr>,
    terminal_env: Option<&OsStr>,
    home_env: Option<&OsStr>,
) -> Result<(), LaunchError> {
    if resolve_executable(ssh_bin, path_env).is_none() {
        return Err(LaunchError::MissingSshBinary(ssh_bin.to_path_buf()));
    }

    match config {
        TerminalConfig::Auto => {
            if resolve_auto_target(path_env, terminal_env, home_env).is_none() {
                return Err(LaunchError::NoTerminalDetected);
            }
        }
        TerminalConfig::Preset(preset) => {
            if !is_preset_available(*preset, path_env, home_env) {
                return Err(LaunchError::MissingTerminalBinary(PathBuf::from(
                    preset.program_name(),
                )));
            }
        }
        TerminalConfig::Custom { executable, args } => {
            validate_custom_config(executable, args)?;
            if resolve_executable(executable, path_env).is_none() {
                return Err(LaunchError::MissingTerminalBinary(executable.clone()));
            }
        }
    }

    Ok(())
}

fn build_command_with_env(
    config: &TerminalConfig,
    helper_exe: &Path,
    session_id: &str,
    path_env: Option<&OsStr>,
    terminal_env: Option<&OsStr>,
    home_env: Option<&OsStr>,
) -> Result<LaunchCommand, LaunchError> {
    if !is_valid_session_id(session_id) {
        return Err(LaunchError::InvalidSessionId);
    }

    if helper_exe.as_os_str().is_empty() || contains_control_chars(helper_exe) {
        return Err(LaunchError::MissingTerminalBinary(helper_exe.to_path_buf()));
    }
    let helper_str = helper_exe.to_string_lossy().into_owned();

    match config {
        TerminalConfig::Auto => match resolve_auto_target(path_env, terminal_env, home_env) {
            Some(AutoTarget::Preset(preset, _)) => Ok(build_preset_command(
                preset,
                &helper_str,
                session_id,
                path_env,
                home_env,
            )),
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            Some(AutoTarget::CustomTerminalEnv(program)) => Ok(LaunchCommand {
                program,
                args: vec![
                    "-e".to_owned(),
                    helper_str,
                    "--launch-ssh".to_owned(),
                    session_id.to_owned(),
                ],
            }),
            None => Err(LaunchError::NoTerminalDetected),
        },
        TerminalConfig::Preset(preset) => Ok(build_preset_command(
            *preset,
            &helper_str,
            session_id,
            path_env,
            home_env,
        )),
        TerminalConfig::Custom { executable, args } => {
            validate_custom_config(executable, args)?;

            let mut expanded = Vec::with_capacity(args.len() + 1);
            for arg in args {
                if arg == "{args}" {
                    expanded.push("--launch-ssh".to_owned());
                    expanded.push(session_id.to_owned());
                } else {
                    expanded.push(expand_custom_arg(arg, &helper_str, session_id));
                }
            }

            Ok(LaunchCommand {
                program: executable.clone(),
                args: expanded,
            })
        }
    }
}

fn build_preset_command(
    preset: TerminalPreset,
    helper_str: &str,
    session_id: &str,
    path_env: Option<&OsStr>,
    home_env: Option<&OsStr>,
) -> LaunchCommand {
    let program = {
        #[cfg(target_os = "macos")]
        {
            resolve_macos_preset_binary(preset, path_env, home_env)
                .unwrap_or_else(|| PathBuf::from(preset.program_name()))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (path_env, home_env);
            PathBuf::from(preset.program_name())
        }
    };

    let helper = helper_str.to_owned();
    let launch_flag = "--launch-ssh".to_owned();
    let sid = session_id.to_owned();

    let args = match preset {
        TerminalPreset::Konsole => {
            // `--separate` forces a dedicated Konsole instance so custom env/working context are preserved
            // instead of attaching to an existing daemon process.
            vec![
                "--separate".to_owned(),
                "-e".to_owned(),
                helper,
                launch_flag,
                sid,
            ]
        }
        TerminalPreset::Ghostty
        | TerminalPreset::Alacritty
        | TerminalPreset::Tilix
        | TerminalPreset::Xterm => vec!["-e".to_owned(), helper, launch_flag, sid],
        TerminalPreset::Kitty
        | TerminalPreset::GnomeTerminal
        | TerminalPreset::GnomeConsole
        | TerminalPreset::Ptyxis
        | TerminalPreset::Foot => {
            vec!["--".to_owned(), helper, launch_flag, sid]
        }
        TerminalPreset::WezTerm => {
            vec![
                "start".to_owned(),
                "--".to_owned(),
                helper,
                launch_flag,
                sid,
            ]
        }
        TerminalPreset::Xfce4Terminal | TerminalPreset::Terminator => {
            vec!["-x".to_owned(), helper, launch_flag, sid]
        }
        TerminalPreset::MacOsTerminalApp => macos_applescript_args(
            "    tell application \"Terminal\"\n        activate\n        do script shellCmd\n    end tell",
            helper,
            sid,
        ),
        TerminalPreset::MacOsITerm2 => macos_applescript_args(
            "    tell application \"iTerm\"\n        activate\n        create window with default profile command shellCmd\n    end tell",
            helper,
            sid,
        ),
        TerminalPreset::MacOsWarp => {
            vec![
                "-na".to_owned(),
                "Warp.app".to_owned(),
                "--args".to_owned(),
                helper,
                launch_flag,
                sid,
            ]
        }
        TerminalPreset::WindowsTerminal => vec!["--".to_owned(), helper, launch_flag, sid],
        TerminalPreset::Cmd => vec!["/k".to_owned(), helper, launch_flag, sid],
        TerminalPreset::PowerShellCore | TerminalPreset::WindowsPowerShell => {
            // PowerShell `-Command` joins trailing args into source text; keep `helper` inside a
            // single-quoted literal with `'` escaped as `''` so `$()`, `;`, `|`, and spaces are inert.
            let escaped_helper = escape_powershell_single_quoted(&helper);
            let ps_cmd = format!("& '{escaped_helper}' --launch-ssh '{sid}'");
            vec!["-NoExit".to_owned(), "-Command".to_owned(), ps_cmd]
        }
    };

    LaunchCommand { program, args }
}

impl TerminalLauncher {
    /// Returns a space-free helper executable path when `helper_exe` contains whitespace,
    /// using a user-owned runtime symlink so terminals and `SSH_ASKPASS` do not word-split it.
    pub fn prepare_launch_helper_path(helper_exe: &Path) -> PathBuf {
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        prepare_launch_helper_path_with_runtime(helper_exe, runtime_dir.as_deref())
    }
}

fn prepare_launch_helper_path_with_runtime(
    helper_exe: &Path,
    runtime_dir: Option<&Path>,
) -> PathBuf {
    if !helper_exe
        .to_string_lossy()
        .chars()
        .any(char::is_whitespace)
    {
        return helper_exe.to_path_buf();
    }

    #[cfg(unix)]
    {
        if let Some(link) = try_create_space_free_helper_symlink(helper_exe, runtime_dir) {
            return link;
        }
    }

    #[cfg(not(unix))]
    let _ = runtime_dir;

    helper_exe.to_path_buf()
}

#[cfg(unix)]
fn try_create_space_free_helper_symlink(
    helper_exe: &Path,
    runtime_dir: Option<&Path>,
) -> Option<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};

    #[cfg(target_os = "linux")]
    let uid = std::fs::metadata("/proc/self").ok().map(|m| m.uid());
    #[cfg(not(target_os = "linux"))]
    let uid: Option<u32> = None;

    let is_secure_dir = |path: &Path| -> bool {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return false;
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            return false;
        }
        uid.is_none_or(|expected| meta.uid() == expected)
    };

    let base_dir = runtime_dir
        .filter(|dir| {
            dir.is_absolute()
                && !dir.to_string_lossy().chars().any(char::is_whitespace)
                && is_secure_dir(dir)
        })
        .map(|dir| dir.join("connmgr"))
        .unwrap_or_else(|| match uid {
            Some(u) => PathBuf::from(format!("/tmp/connmgr-{u}")),
            None => PathBuf::from(format!("/tmp/connmgr-{}", std::process::id())),
        });

    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    let created_fresh = match builder.create(&base_dir) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(_) => return None,
    };

    let meta = std::fs::symlink_metadata(&base_dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() || (meta.permissions().mode() & 0o077) != 0 {
        return None;
    }
    if let Some(expected_uid) = uid {
        if meta.uid() != expected_uid {
            return None;
        }
    } else if !created_fresh {
        return None;
    }

    let link_path = base_dir.join(helper_binary_name());
    if link_path.to_string_lossy().chars().any(char::is_whitespace) {
        return None;
    }

    if std::fs::read_link(&link_path).ok().as_deref() != Some(helper_exe) {
        if std::fs::symlink_metadata(&link_path).is_ok() {
            std::fs::remove_file(&link_path).ok()?;
        }
        symlink(helper_exe, &link_path).ok()?;
    }

    Some(link_path)
}

fn macos_applescript_args(app_body: &str, helper: String, sid: String) -> Vec<String> {
    let script = format!(
        "on run argv\n\
         \x20   set helperExe to item 1 of argv\n\
         \x20   set sessionId to item 2 of argv\n\
         \x20   set shellCmd to quoted form of helperExe & \" --launch-ssh \" & quoted form of sessionId\n\
         {app_body}\n\
         end run"
    );
    vec!["-e".to_owned(), script, helper, sid]
}

fn escape_powershell_single_quoted(value: &str) -> String {
    value.replace('\'', "''")
}

fn expand_custom_arg(template: &str, helper_exe: &str, session_id: &str) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open..];
        if let Some(tail) = after_open.strip_prefix("{exe}") {
            out.push_str(helper_exe);
            rest = tail;
        } else if let Some(tail) = after_open.strip_prefix("{session_id}") {
            out.push_str(session_id);
            rest = tail;
        } else {
            out.push('{');
            rest = &after_open[1..];
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(prefix: &str) -> Self {
            let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "connmgr_term_test_{prefix}_{}_{id}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create test temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn create_executable(&self, rel: &str) -> PathBuf {
            let p = self.path.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("create parent dirs");
            }
            fs::write(&p, b"#!/bin/sh\nexit 0\n").expect("write dummy executable");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755))
                    .expect("chmod +x dummy executable");
            }
            p
        }

        fn create_non_executable(&self, rel: &str) -> PathBuf {
            let p = self.path.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("create parent dirs");
            }
            fs::write(&p, b"not executable").expect("write non-executable file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o644))
                    .expect("chmod 0644 non-executable");
            }
            p
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    const VALID_SESSION_ID: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz012345";

    #[test]
    fn build_command_rejects_non_alphanumeric_session_id_and_missing_binaries() {
        let helper = Path::new("/opt/connmgr/connmgr-helper");
        let cfg = TerminalConfig::Preset(TerminalPreset::Alacritty);

        for bad_id in [
            "abc; rm -rf /",
            "a b",
            "",
            "too_short_id",
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456",
            "../etc/passwd_012345678901234567",
            "AbCdEfGhIjKlMnOpQrStUvWxYz01234\n",
            "AbCdEfGhIjKlMnOpQrStUvWxYz01234$",
        ] {
            let err = TerminalLauncher::build_command(&cfg, helper, bad_id)
                .expect_err("bad session_id must fail");
            assert!(
                matches!(err, LaunchError::InvalidSessionId),
                "expected InvalidSessionId for {bad_id:?}, got {err:?}"
            );
        }

        let missing_ssh = Path::new("/nonexistent/bin/ssh_missing_12345");
        let ssh_err = TerminalLauncher::preflight(missing_ssh, &cfg)
            .expect_err("missing ssh binary must fail preflight");
        assert!(
            matches!(ssh_err, LaunchError::MissingSshBinary(ref p) if p == missing_ssh),
            "expected MissingSshBinary, got {ssh_err:?}"
        );

        let dir = TestDir::new("missing_term");
        let dummy_ssh = dir.create_executable("ssh");
        let missing_term = dir.path().join("missing-terminal");
        let custom_cfg = TerminalConfig::Custom {
            executable: missing_term.clone(),
            args: vec!["-e".into(), "{exe}".into(), "{args}".into()],
        };
        let term_err = TerminalLauncher::preflight(&dummy_ssh, &custom_cfg)
            .expect_err("missing custom terminal must fail preflight");
        assert!(
            matches!(term_err, LaunchError::MissingTerminalBinary(ref p) if p == &missing_term),
            "expected MissingTerminalBinary, got {term_err:?}"
        );

        let empty_path = OsString::new();
        let missing_preset_err = preflight_with_env(
            &dummy_ssh,
            &TerminalConfig::Preset(TerminalPreset::Alacritty),
            Some(&empty_path),
            None,
            None,
        )
        .expect_err("missing preset binary in empty PATH must fail preflight");
        assert!(
            matches!(
                missing_preset_err,
                LaunchError::MissingTerminalBinary(ref p) if p == Path::new("alacritty")
            ),
            "expected MissingTerminalBinary(alacritty), got {missing_preset_err:?}"
        );

        #[cfg(unix)]
        {
            let non_exec_ssh = dir.create_non_executable("non_exec_ssh");
            let non_exec_err = TerminalLauncher::preflight(&non_exec_ssh, &custom_cfg)
                .expect_err("non-executable ssh must fail preflight");
            assert!(matches!(non_exec_err, LaunchError::MissingSshBinary(_)));
        }
    }

    #[test]
    fn build_command_produces_injection_safe_argv_for_linux_macos_and_windows_presets() {
        let helper = Path::new("/opt/my apps/connmgr-helper");

        // Linux presets
        let gnome = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::GnomeTerminal),
            helper,
            VALID_SESSION_ID,
        )
        .expect("gnome-terminal command");
        assert_eq!(gnome.program, PathBuf::from("gnome-terminal"));
        assert_eq!(
            gnome.args,
            vec![
                "--",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        let alacritty = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::Alacritty),
            helper,
            VALID_SESSION_ID,
        )
        .expect("alacritty command");
        assert_eq!(alacritty.program, PathBuf::from("alacritty"));
        assert_eq!(
            alacritty.args,
            vec![
                "-e",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        let ghostty = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::Ghostty),
            helper,
            VALID_SESSION_ID,
        )
        .expect("ghostty command");
        assert_eq!(ghostty.program, PathBuf::from("ghostty"));
        assert_eq!(
            ghostty.args,
            vec![
                "-e",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        let kitty = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::Kitty),
            helper,
            VALID_SESSION_ID,
        )
        .expect("kitty command");
        assert_eq!(kitty.program, PathBuf::from("kitty"));
        assert_eq!(
            kitty.args,
            vec![
                "--",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        let wezterm = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::WezTerm),
            helper,
            VALID_SESSION_ID,
        )
        .expect("wezterm command");
        assert_eq!(wezterm.program, PathBuf::from("wezterm"));
        assert_eq!(
            wezterm.args,
            vec![
                "start",
                "--",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        let konsole = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::Konsole),
            helper,
            VALID_SESSION_ID,
        )
        .expect("konsole command");
        assert_eq!(konsole.program, PathBuf::from("konsole"));
        assert_eq!(
            konsole.args,
            vec![
                "--separate",
                "-e",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        let xfce4 = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::Xfce4Terminal),
            helper,
            VALID_SESSION_ID,
        )
        .expect("xfce4-terminal command");
        assert_eq!(xfce4.program, PathBuf::from("xfce4-terminal"));
        assert_eq!(
            xfce4.args,
            vec![
                "-x",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        let foot = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::Foot),
            helper,
            VALID_SESSION_ID,
        )
        .expect("foot command");
        assert_eq!(foot.program, PathBuf::from("foot"));
        assert_eq!(
            foot.args,
            vec![
                "--",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        let xterm = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::Xterm),
            helper,
            VALID_SESSION_ID,
        )
        .expect("xterm command");
        assert_eq!(xterm.program, PathBuf::from("xterm"));
        assert_eq!(
            xterm.args,
            vec![
                "-e",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        // macOS presets (osascript with `on run argv`, zero string interpolation)
        let mac_term = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::MacOsTerminalApp),
            helper,
            VALID_SESSION_ID,
        )
        .expect("Terminal.app command");
        assert_eq!(mac_term.program, PathBuf::from("osascript"));
        assert!(
            mac_term
                .args
                .iter()
                .any(|a| a.contains("on run argv") && a.contains("quoted form of")),
            "expected AppleScript `on run argv`, got {:?}",
            mac_term.args
        );
        assert!(
            !mac_term.args.iter().any(|a| a.contains("on run argv")
                && (a.contains(VALID_SESSION_ID) || a.contains("/opt/my apps/connmgr-helper"))),
            "helper path and session_id must not be interpolated into AppleScript source"
        );
        assert_eq!(
            &mac_term.args[mac_term.args.len() - 2..],
            &["/opt/my apps/connmgr-helper", VALID_SESSION_ID]
        );

        let mac_iterm = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::MacOsITerm2),
            helper,
            VALID_SESSION_ID,
        )
        .expect("iTerm2 command");
        assert_eq!(mac_iterm.program, PathBuf::from("osascript"));
        assert!(
            mac_iterm
                .args
                .iter()
                .any(|a| a.contains("on run argv") && a.contains("iTerm")),
            "expected iTerm2 AppleScript `on run argv`, got {:?}",
            mac_iterm.args
        );
        assert!(
            !mac_iterm.args.iter().any(|a| a.contains("on run argv")
                && (a.contains(VALID_SESSION_ID) || a.contains("/opt/my apps/connmgr-helper"))),
            "helper path and session_id must not be interpolated into AppleScript source"
        );
        assert_eq!(
            &mac_iterm.args[mac_iterm.args.len() - 2..],
            &["/opt/my apps/connmgr-helper", VALID_SESSION_ID]
        );

        let mac_warp = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::MacOsWarp),
            helper,
            VALID_SESSION_ID,
        )
        .expect("Warp command");
        assert_eq!(mac_warp.program, PathBuf::from("open"));
        assert_eq!(
            mac_warp.args,
            vec![
                "-na",
                "Warp.app",
                "--args",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        // Windows presets
        let win_helper = Path::new(r"C:\Program Files\connmgr\connmgr-helper.exe");
        let wt = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::WindowsTerminal),
            win_helper,
            VALID_SESSION_ID,
        )
        .expect("wt.exe command");
        assert_eq!(wt.program, PathBuf::from("wt.exe"));
        assert_eq!(
            wt.args,
            vec![
                "--",
                r"C:\Program Files\connmgr\connmgr-helper.exe",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        let cmd = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::Cmd),
            win_helper,
            VALID_SESSION_ID,
        )
        .expect("cmd.exe command");
        assert_eq!(cmd.program, PathBuf::from("cmd.exe"));
        assert_eq!(
            cmd.args,
            vec![
                "/k",
                r"C:\Program Files\connmgr\connmgr-helper.exe",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        let quoted_win_helper = Path::new(r"C:\Users\O'Brien\connmgr-helper.exe");
        let pwsh = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::PowerShellCore),
            quoted_win_helper,
            VALID_SESSION_ID,
        )
        .expect("pwsh.exe command");
        assert_eq!(pwsh.program, PathBuf::from("pwsh.exe"));
        assert_eq!(pwsh.args[0], "-NoExit");
        assert_eq!(pwsh.args[1], "-Command");
        assert_eq!(
            pwsh.args[2],
            format!(r"& 'C:\Users\O''Brien\connmgr-helper.exe' --launch-ssh '{VALID_SESSION_ID}'")
        );

        let winps = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::WindowsPowerShell),
            win_helper,
            VALID_SESSION_ID,
        )
        .expect("powershell.exe command");
        assert_eq!(winps.program, PathBuf::from("powershell.exe"));
        assert_eq!(winps.args[0], "-NoExit");
        assert_eq!(winps.args[1], "-Command");
        assert_eq!(
            winps.args[2],
            format!(
                r"& 'C:\Program Files\connmgr\connmgr-helper.exe' --launch-ssh '{VALID_SESSION_ID}'"
            )
        );
    }

    #[test]
    fn custom_terminal_substitutes_exe_and_args_placeholders_without_shell() {
        let helper = Path::new("/tmp/with space/connmgr-helper");
        let cfg = TerminalConfig::Custom {
            executable: PathBuf::from("/usr/local/bin/my-term"),
            args: vec![
                "--title".into(),
                "SSH Session".into(),
                "-e".into(),
                "{exe}".into(),
                "{args}".into(),
            ],
        };

        let cmd = TerminalLauncher::build_command(&cfg, helper, VALID_SESSION_ID)
            .expect("custom terminal command");
        assert_eq!(cmd.program, PathBuf::from("/usr/local/bin/my-term"));
        assert_eq!(
            cmd.args,
            vec![
                "--title",
                "SSH Session",
                "-e",
                "/tmp/with space/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );
        assert!(!cmd.args.iter().any(|a| a == "-c" || a == "/c"));

        let session_id_cfg = TerminalConfig::Custom {
            executable: PathBuf::from("/usr/local/bin/my-term"),
            args: vec![
                "-e".into(),
                "{exe}".into(),
                "--launch-ssh".into(),
                "{session_id}".into(),
            ],
        };
        let cmd2 = TerminalLauncher::build_command(&session_id_cfg, helper, VALID_SESSION_ID)
            .expect("custom terminal command with {session_id}");
        assert_eq!(
            cmd2.args,
            vec![
                "-e",
                "/tmp/with space/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );

        let empty_args_cfg = TerminalConfig::Custom {
            executable: PathBuf::from("/usr/local/bin/my-term"),
            args: Vec::new(),
        };
        assert!(matches!(
            TerminalLauncher::build_command(&empty_args_cfg, helper, VALID_SESSION_ID),
            Err(LaunchError::MissingTerminalBinary(_))
        ));

        let empty_exe_cfg = TerminalConfig::Custom {
            executable: PathBuf::new(),
            args: vec!["{exe}".into(), "{args}".into()],
        };
        assert!(matches!(
            TerminalLauncher::build_command(&empty_exe_cfg, helper, VALID_SESSION_ID),
            Err(LaunchError::MissingTerminalBinary(_))
        ));
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    #[test]
    fn linux_auto_detection_respects_priority_and_safe_terminal_env() {
        let dir = TestDir::new("linux_detect");
        dir.create_executable("xterm");
        dir.create_executable("alacritty");
        dir.create_executable("ghostty");
        dir.create_executable("ssh");

        let path_env = dir.path().as_os_str();

        // Priority order: ghostty > kitty > alacritty > ... > xterm
        let available = detect_available_with_env(Some(path_env), None, None);
        assert_eq!(
            available,
            vec![
                TerminalPreset::Ghostty,
                TerminalPreset::Alacritty,
                TerminalPreset::Xterm,
            ]
        );

        // $TERMINAL promotes known preset to the front without duplicating it
        let term_env = OsString::from("xterm");
        let with_override = detect_available_with_env(Some(path_env), Some(&term_env), None);
        assert_eq!(
            with_override,
            vec![
                TerminalPreset::Xterm,
                TerminalPreset::Ghostty,
                TerminalPreset::Alacritty,
            ]
        );

        // Malicious $TERMINAL with shell metacharacters is never shell-evaluated; falls back cleanly
        let malicious_env = OsString::from("xterm; rm -rf /");
        let with_malicious = detect_available_with_env(Some(path_env), Some(&malicious_env), None);
        assert_eq!(
            with_malicious,
            vec![
                TerminalPreset::Ghostty,
                TerminalPreset::Alacritty,
                TerminalPreset::Xterm,
            ]
        );

        // Empty PATH returns NoTerminalDetected in Auto preflight/build_command
        let empty_path = OsString::new();
        let ssh_path = dir.path().join("ssh");
        let preflight_err = preflight_with_env(
            &ssh_path,
            &TerminalConfig::Auto,
            Some(&empty_path),
            None,
            None,
        )
        .expect_err("empty PATH should fail Auto preflight");
        assert!(matches!(preflight_err, LaunchError::NoTerminalDetected));

        let build_err = build_command_with_env(
            &TerminalConfig::Auto,
            Path::new("/opt/connmgr-helper"),
            VALID_SESSION_ID,
            Some(&empty_path),
            None,
            None,
        )
        .expect_err("empty PATH should fail Auto build_command");
        assert!(matches!(build_err, LaunchError::NoTerminalDetected));

        // Non-preset executable in $TERMINAL is invoked directly with `-e` (no shell)
        let custom_term = dir.create_executable("st");
        let custom_env = custom_term.as_os_str().to_os_string();
        let cmd = build_command_with_env(
            &TerminalConfig::Auto,
            Path::new("/opt/connmgr-helper"),
            VALID_SESSION_ID,
            Some(path_env),
            Some(&custom_env),
            None,
        )
        .expect("custom $TERMINAL executable should build command");
        assert_eq!(cmd.program, custom_term);
        assert_eq!(
            cmd.args,
            vec![
                "-e",
                "/opt/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );
    }

    #[test]
    fn resolve_helper_exe_finds_adjacent_and_deps_parent_binary() {
        let dir = TestDir::new("helper_lookup");
        let helper_name = helper_binary_name();

        let adjacent_helper = dir.create_executable(&format!("bin/{helper_name}"));
        let main_exe = dir.path().join("bin/connmgr");
        let resolved = resolve_helper_exe_near(&main_exe).expect("adjacent helper");
        assert_eq!(resolved, adjacent_helper);

        let deps_exe = dir.path().join("bin/deps/terminal_launcher-12345");
        let resolved_from_deps =
            resolve_helper_exe_near(&deps_exe).expect("deps parent helper fallback");
        assert_eq!(resolved_from_deps, adjacent_helper);

        let missing_exe = dir.path().join("empty_dir/connmgr");
        let err = resolve_helper_exe_near(&missing_exe).expect_err("missing helper must fail");
        assert!(matches!(err, LaunchError::SpawnFailed(_)));
    }

    #[test]
    fn spawn_returns_spawn_failed_for_missing_binary_and_succeeds_for_valid_binary() {
        let missing_cmd = LaunchCommand {
            program: PathBuf::from("/nonexistent/connmgr-terminal-missing-999"),
            args: vec!["--version".to_owned()],
        };
        let err = TerminalLauncher::spawn(&missing_cmd).expect_err("missing binary must fail");
        assert!(matches!(err, LaunchError::SpawnFailed(_)));

        #[cfg(unix)]
        {
            let dir = TestDir::new("spawn_ok");
            let dummy = dir.create_executable("ok-term");
            let ok_cmd = LaunchCommand {
                program: dummy,
                args: vec!["--launch-ssh".to_owned(), VALID_SESSION_ID.to_owned()],
            };
            TerminalLauncher::spawn(&ok_cmd).expect("spawn dummy executable");
        }
    }

    #[test]
    fn terminal_config_and_preset_implement_serde_and_display() {
        fn assert_serde<T: serde::Serialize + serde::de::DeserializeOwned>() {}
        assert_serde::<TerminalPreset>();
        assert_serde::<TerminalConfig>();

        assert_eq!(TerminalPreset::Ghostty.display_name(), "Ghostty");
        assert_eq!(
            TerminalPreset::MacOsTerminalApp.display_name(),
            "Terminal.app"
        );
        assert_eq!(
            TerminalPreset::WindowsTerminal.display_name(),
            "Windows Terminal"
        );
        assert!(
            LaunchError::InvalidSessionId
                .to_string()
                .contains("session")
        );
    }

    #[test]
    fn custom_terminal_expands_placeholders_in_single_pass() {
        let helper = Path::new("/opt/{session_id}/connmgr-helper");
        let cfg = TerminalConfig::Custom {
            executable: PathBuf::from("/usr/local/bin/my-term"),
            args: vec![
                "-e".into(),
                "{exe}".into(),
                "--launch-ssh".into(),
                "{session_id}".into(),
            ],
        };

        let cmd = TerminalLauncher::build_command(&cfg, helper, VALID_SESSION_ID)
            .expect("single-pass placeholder expansion");
        assert_eq!(
            cmd.args,
            vec![
                "-e",
                "/opt/{session_id}/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID,
            ],
            "substituted {{exe}} value must not be re-scanned for {{session_id}}"
        );
    }

    #[test]
    fn build_command_supports_new_linux_presets() {
        let helper = Path::new("/opt/my apps/connmgr-helper");

        let ptyxis = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::Ptyxis),
            helper,
            VALID_SESSION_ID,
        )
        .expect("ptyxis command");
        assert_eq!(ptyxis.program, PathBuf::from("ptyxis"));
        assert_eq!(
            ptyxis.args,
            vec![
                "--",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );
        assert_eq!(TerminalPreset::Ptyxis.display_name(), "Ptyxis");

        let kgx = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::GnomeConsole),
            helper,
            VALID_SESSION_ID,
        )
        .expect("kgx command");
        assert_eq!(kgx.program, PathBuf::from("kgx"));
        assert_eq!(
            kgx.args,
            vec![
                "--",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );
        assert_eq!(
            TerminalPreset::GnomeConsole.display_name(),
            "GNOME Console (kgx)"
        );

        let tilix = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::Tilix),
            helper,
            VALID_SESSION_ID,
        )
        .expect("tilix command");
        assert_eq!(tilix.program, PathBuf::from("tilix"));
        assert_eq!(
            tilix.args,
            vec![
                "-e",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );
        assert_eq!(TerminalPreset::Tilix.display_name(), "Tilix");

        let terminator = TerminalLauncher::build_command(
            &TerminalConfig::Preset(TerminalPreset::Terminator),
            helper,
            VALID_SESSION_ID,
        )
        .expect("terminator command");
        assert_eq!(terminator.program, PathBuf::from("terminator"));
        assert_eq!(
            terminator.args,
            vec![
                "-x",
                "/opt/my apps/connmgr-helper",
                "--launch-ssh",
                VALID_SESSION_ID
            ]
        );
        assert_eq!(TerminalPreset::Terminator.display_name(), "Terminator");
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    #[test]
    fn detect_installed_with_env_returns_only_installed_with_paths_and_respects_terminal_env() {
        let dir = TestDir::new("detect_installed");
        let ptyxis_path = dir.create_executable("ptyxis");
        let kgx_path = dir.create_executable("kgx");
        let tilix_path = dir.create_executable("tilix");
        let terminator_path = dir.create_executable("terminator");
        let xterm_path = dir.create_executable("xterm");

        let path_env = dir.path().as_os_str();
        let detected = detect_installed_with_env(Some(path_env), None, None);
        assert_eq!(
            detected,
            vec![
                DetectedTerminal {
                    preset: TerminalPreset::GnomeConsole,
                    display_name: "GNOME Console (kgx)",
                    executable_path: kgx_path.clone(),
                },
                DetectedTerminal {
                    preset: TerminalPreset::Ptyxis,
                    display_name: "Ptyxis",
                    executable_path: ptyxis_path.clone(),
                },
                DetectedTerminal {
                    preset: TerminalPreset::Tilix,
                    display_name: "Tilix",
                    executable_path: tilix_path.clone(),
                },
                DetectedTerminal {
                    preset: TerminalPreset::Terminator,
                    display_name: "Terminator",
                    executable_path: terminator_path.clone(),
                },
                DetectedTerminal {
                    preset: TerminalPreset::Xterm,
                    display_name: "xterm",
                    executable_path: xterm_path.clone(),
                },
            ]
        );

        let term_env = OsString::from("terminator");
        let promoted = detect_installed_with_env(Some(path_env), Some(&term_env), None);
        assert_eq!(promoted.len(), 5);
        assert_eq!(promoted[0].preset, TerminalPreset::Terminator);
        assert_eq!(promoted[0].executable_path, terminator_path);
        assert_eq!(
            promoted
                .iter()
                .filter(|d| d.preset == TerminalPreset::Terminator)
                .count(),
            1
        );

        let empty_path = OsString::new();
        assert!(detect_installed_with_env(Some(&empty_path), None, None).is_empty());

        let live_installed: Vec<TerminalPreset> = TerminalLauncher::detect_installed()
            .into_iter()
            .map(|d| d.preset)
            .collect();
        assert_eq!(TerminalLauncher::detect_available(), live_installed);
    }

    #[cfg(unix)]
    #[test]
    fn prepare_launch_helper_path_creates_space_free_symlink_when_path_contains_spaces() {
        let dir = TestDir::new("space helper");
        let helper = dir.create_executable("with space/connmgr-helper");
        let runtime_root = TestDir::new("space_free_runtime");
        std::fs::set_permissions(
            runtime_root.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("chmod 0700");

        let prepared = prepare_launch_helper_path_with_runtime(&helper, Some(runtime_root.path()));
        assert!(
            !prepared.to_string_lossy().chars().any(char::is_whitespace),
            "prepared helper path must not contain whitespace: {}",
            prepared.display()
        );
        let canonical_prepared = std::fs::canonicalize(&prepared).expect("canonical prepared");
        let canonical_helper = std::fs::canonicalize(&helper).expect("canonical helper");
        assert_eq!(canonical_prepared, canonical_helper);

        let no_space_dir = TestDir::new("no_space_helper");
        let plain_helper = no_space_dir.create_executable("connmgr-helper");
        assert_eq!(
            prepare_launch_helper_path_with_runtime(&plain_helper, Some(runtime_root.path())),
            plain_helper
        );
    }
}
