//! Application settings persistence for `connmgr`.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SETTINGS_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

use i18n_core::LocaleCode;
use serde::{Deserialize, Serialize};
use terminal_launcher::TerminalConfig;

/// User-selected application color theme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    /// Follow the operating system's light/dark appearance.
    #[default]
    System,
    /// Force Ant Design light theme.
    Light,
    /// Force Ant Design dark theme.
    Dark,
}

impl ThemeMode {
    /// All supported theme modes in display order.
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];
}

/// Errors returned while loading or saving [`AppSettings`].
#[derive(Debug)]
pub enum SettingsError {
    /// Reading or writing the settings file failed.
    Io { path: PathBuf, source: io::Error },
    /// Parsing TOML settings failed.
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    /// Serializing settings to TOML failed.
    Serialize(toml::ser::Error),
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(
                    f,
                    "failed to access settings file '{}': {source}",
                    path.display()
                )
            }
            Self::Parse { path, source } => {
                write!(
                    f,
                    "failed to parse settings TOML '{}': {source}",
                    path.display()
                )
            }
            Self::Serialize(source) => {
                write!(f, "failed to serialize settings TOML: {source}")
            }
        }
    }
}

impl std::error::Error for SettingsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Parse { source, .. } => Some(source),
            Self::Serialize(source) => Some(source),
        }
    }
}

/// Persistent user preferences for `connmgr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub theme_mode: ThemeMode,
    pub locale: LocaleCode,
    pub terminal: TerminalConfig,
    pub vault_autolock_minutes: u32,
    pub use_os_keyring: bool,
    pub ssh_config_path: Option<PathBuf>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::System,
            locale: LocaleCode::Default,
            terminal: TerminalConfig::Auto,
            vault_autolock_minutes: 15,
            use_os_keyring: false,
            ssh_config_path: None,
        }
    }
}

impl AppSettings {
    /// Default per-user configuration file path (`settings.toml`).
    pub fn default_path() -> Option<PathBuf> {
        directories::ProjectDirs::from("com", "connmgr", "connmgr")
            .map(|dirs| dirs.config_dir().join("settings.toml"))
    }

    /// Loads settings from `path`, returning [`AppSettings::default`] if the file does not exist.
    pub fn load_from_path(path: &Path) -> Result<Self, SettingsError> {
        match fs::read_to_string(path) {
            Ok(raw) => toml::from_str(&raw).map_err(|source| SettingsError::Parse {
                path: path.to_path_buf(),
                source,
            }),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(SettingsError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// Atomically saves settings to `path`, creating parent directories if needed.
    pub fn save_to_path(&self, path: &Path) -> Result<(), SettingsError> {
        let serialized = toml::to_string_pretty(self).map_err(SettingsError::Serialize)?;

        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        if let Some(dir) = parent
            && !dir.exists()
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .map_err(|source| SettingsError::Io {
                        path: dir.to_path_buf(),
                        source,
                    })?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir).map_err(|source| SettingsError::Io {
                    path: dir.to_path_buf(),
                    source,
                })?;
            }
        }

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("settings.toml");
        let seq = SETTINGS_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
        let tmp_path = match parent {
            Some(dir) => dir.join(tmp_name),
            None => PathBuf::from(tmp_name),
        };

        let write_result = (|| -> io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(serialized.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();

        if let Err(source) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(SettingsError::Io {
                path: path.to_path_buf(),
                source,
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_settings_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "connmgr-settings-{tag}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn settings_toml_round_trips_and_defaults_safely() {
        let defaults = AppSettings::default();
        assert_eq!(defaults.theme_mode, ThemeMode::System);
        assert_eq!(defaults.locale, LocaleCode::Default);
        assert_eq!(defaults.terminal, TerminalConfig::Auto);
        assert_eq!(defaults.vault_autolock_minutes, 15);
        assert!(!defaults.use_os_keyring);
        assert!(defaults.ssh_config_path.is_none());

        let dir = temp_settings_dir("roundtrip");
        let path = dir.join("nested").join("settings.toml");

        let missing_loaded = AppSettings::load_from_path(&path).expect("missing file defaults");
        assert_eq!(missing_loaded, defaults);

        let custom = AppSettings {
            theme_mode: ThemeMode::Dark,
            locale: LocaleCode::IdId,
            terminal: TerminalConfig::Preset(terminal_launcher::TerminalPreset::Ghostty),
            vault_autolock_minutes: 30,
            use_os_keyring: true,
            ssh_config_path: Some(PathBuf::from("/tmp/custom_ssh_config")),
        };
        custom.save_to_path(&path).expect("save settings");
        let loaded = AppSettings::load_from_path(&path).expect("reload settings");
        assert_eq!(loaded, custom);

        // Partial TOML file safely defaults omitted keys.
        let partial_path = dir.join("partial.toml");
        fs::write(&partial_path, "theme_mode = \"light\"\n").expect("write partial toml");
        let partial = AppSettings::load_from_path(&partial_path).expect("load partial toml");
        assert_eq!(partial.theme_mode, ThemeMode::Light);
        assert_eq!(partial.locale, LocaleCode::Default);
        assert_eq!(partial.terminal, TerminalConfig::Auto);
        assert_eq!(partial.vault_autolock_minutes, 15);
        assert!(!partial.use_os_keyring);

        // Corrupt TOML returns SettingsError::Parse.
        let bad_path = dir.join("bad.toml");
        fs::write(&bad_path, "theme_mode = [unclosed").expect("write bad toml");
        let err = AppSettings::load_from_path(&bad_path).expect_err("invalid TOML must error");
        assert!(matches!(err, SettingsError::Parse { .. }));

        let _ = fs::remove_dir_all(&dir);
    }
}
