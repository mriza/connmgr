//! Headless application state controller for `connmgr`.

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use askpass_core::{
    AskpassSessionHandle, InteractivePromptKind, InteractivePromptRequest,
    InteractivePromptResponse, LaunchPlan,
};
use i18n_core::{I18nCatalog, LocaleCode};
use secrecy::{ExposeSecret, SecretString};
use ssh_config_core::{
    BackupEntry, ForwardRule, HostDraft, HostEntryView, LoadedConfig, SaveOutcome, SshConfigDoc,
    SshConfigStore, ValidationError, parse_and_validate_port, parse_and_validate_u32,
    validate_host_draft,
};
use ssh_keys_core::{DiscoveredKey, GenerateKeyRequest, KeyAlgorithm, KeyError, SshKeyManager};
use terminal_launcher::{LaunchError, TerminalConfig, TerminalLauncher};
use vault_core::{KeyringBackend, OsKeyringBackend, VaultError, VaultSession, VaultStore};
use zeroize::Zeroize;

use crate::settings::{AppSettings, ThemeMode};

/// Gate screen shown when the vault is not yet unlocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthGateState {
    FirstTimeSetup,
    Locked,
}

/// Top-level workspace tabs when the vault is unlocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActiveTab {
    #[default]
    Connections,
    SshKeys,
}

/// Editor sub-tabs inside the Connections detail view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProfileEditorTab {
    #[default]
    Basic,
    Network,
    Custom,
    Raw,
}

/// Transient toast / banner feedback shown in the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusSeverity {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBanner {
    pub severity: StatusSeverity,
    pub title: String,
    pub body: Option<String>,
}

/// Filesystem paths used by [`AppState`].
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub settings_path: PathBuf,
    pub vault_path: PathBuf,
    pub ssh_dir: PathBuf,
    pub default_ssh_config_path: PathBuf,
}

impl AppPaths {
    /// Resolves standard per-user paths for `connmgr`.
    pub fn resolve_default() -> Result<Self, String> {
        let settings_path = AppSettings::default_path()
            .ok_or_else(|| "unable to determine settings directory".to_owned())?;
        let vault_path = VaultStore::default_path().map_err(|e| e.to_string())?;
        let ssh_dir = SshKeyManager::default_ssh_dir().map_err(|e| e.to_string())?;
        let default_ssh_config_path = SshConfigStore::default_path().map_err(|e| e.to_string())?;
        Ok(Self {
            settings_path,
            vault_path,
            ssh_dir,
            default_ssh_config_path,
        })
    }
}

/// Editable draft state for a single SSH `Host` profile.
#[derive(Debug, Clone, Default)]
pub struct ProfileDraftForm {
    pub original_index: Option<usize>,
    pub original_alias: Option<String>,
    pub patterns_text: String,
    pub hostname: String,
    pub user: String,
    pub port: String,
    pub identity_file: String,
    pub extra_identity_files: Vec<String>,
    pub identities_only: bool,
    pub proxy_jump: String,
    pub proxy_command: String,
    pub forward_agent: Option<bool>,
    pub compression: Option<bool>,
    pub server_alive_interval: String,
    pub server_alive_count_max: String,
    pub connect_timeout: String,
    pub strict_host_key_checking: String,
    pub local_forwards: Vec<String>,
    pub remote_forwards: Vec<String>,
    pub dynamic_forwards: Vec<String>,
    pub custom_directives: Vec<(String, String)>,
    pub vault_password_input: String,
    pub vault_password_dirty: bool,
    pub vault_password_clear: bool,
    pub vault_password_revealed: bool,
    pub has_stored_vault_password: bool,
}

impl ProfileDraftForm {
    /// Builds an editor form from an existing [`HostEntryView`].
    pub fn from_host_view(view: &HostEntryView, has_stored_vault_password: bool) -> Self {
        let d = &view.draft;
        let mut custom_directives = Vec::new();
        let mut strict_host_key_checking = String::new();
        for (k, v) in &d.custom_directives {
            if k.eq_ignore_ascii_case("StrictHostKeyChecking")
                && strict_host_key_checking.is_empty()
            {
                strict_host_key_checking = v.clone();
            } else {
                custom_directives.push((k.clone(), v.clone()));
            }
        }

        Self {
            original_index: Some(view.index),
            original_alias: (!view.primary_alias.is_empty()).then(|| view.primary_alias.clone()),
            patterns_text: d.patterns.join(" "),
            hostname: d.hostname.clone().unwrap_or_default(),
            user: d.user.clone().unwrap_or_default(),
            port: d.port.map(|p| p.to_string()).unwrap_or_default(),
            identity_file: d.identity_files.first().cloned().unwrap_or_default(),
            extra_identity_files: d.identity_files.iter().skip(1).cloned().collect(),
            identities_only: d.identities_only.unwrap_or(false),
            proxy_jump: d.proxy_jump.clone().unwrap_or_default(),
            proxy_command: d.proxy_command.clone().unwrap_or_default(),
            forward_agent: d.forward_agent,
            compression: d.compression,
            server_alive_interval: d
                .server_alive_interval
                .map(|v| v.to_string())
                .unwrap_or_default(),
            server_alive_count_max: d
                .server_alive_count_max
                .map(|v| v.to_string())
                .unwrap_or_default(),
            connect_timeout: d.connect_timeout.map(|v| v.to_string()).unwrap_or_default(),
            strict_host_key_checking,
            local_forwards: d
                .local_forwards
                .iter()
                .map(|r| r.bind_and_target.clone())
                .collect(),
            remote_forwards: d
                .remote_forwards
                .iter()
                .map(|r| r.bind_and_target.clone())
                .collect(),
            dynamic_forwards: d
                .dynamic_forwards
                .iter()
                .map(|r| r.bind_and_target.clone())
                .collect(),
            custom_directives,
            vault_password_input: String::new(),
            vault_password_dirty: false,
            vault_password_clear: false,
            vault_password_revealed: false,
            has_stored_vault_password,
        }
    }

    pub fn primary_alias(&self) -> String {
        self.patterns_text
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_owned()
    }

    pub fn is_wildcard(&self) -> bool {
        self.patterns_text
            .split_whitespace()
            .any(|p| p.contains('*') || p.contains('?'))
    }
}

/// Pending external modification conflict awaiting user resolution.
#[derive(Debug, Clone)]
pub struct PendingConflict {
    pub config_path: PathBuf,
    pub disk_sha256: [u8; 32],
    pub deleting_index: Option<usize>,
    pub deleting_alias: Option<String>,
}

/// Action blocked by unsaved profile changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsavedAction {
    SelectHost(usize),
    NewProfile,
    DuplicateSelected,
    ConnectSelected,
}

/// Modal state for Quick Connect.
#[derive(Debug, Clone, Default)]
pub struct QuickConnectModalState {
    pub open: bool,
    pub target: String,
    pub save_as_profile: bool,
    pub error: Option<String>,
}

/// Modal state for generating a new SSH key.
#[derive(Debug, Clone)]
pub struct GenerateKeyModalState {
    pub open: bool,
    pub algorithm: KeyAlgorithm,
    pub filename: String,
    pub comment: String,
    pub passphrase: String,
    pub save_passphrase_to_vault: bool,
    pub overwrite: bool,
    pub already_exists_warning: bool,
    pub error: Option<String>,
}

impl Default for GenerateKeyModalState {
    fn default() -> Self {
        Self {
            open: false,
            algorithm: KeyAlgorithm::Ed25519,
            filename: String::new(),
            comment: String::new(),
            passphrase: String::new(),
            save_passphrase_to_vault: true,
            overwrite: false,
            already_exists_warning: false,
            error: None,
        }
    }
}

/// Modal state for storing a key passphrase in the vault.
#[derive(Debug, Clone, Default)]
pub struct KeyPassphraseModalState {
    pub open: bool,
    pub key_name: String,
    pub key_path: PathBuf,
    pub passphrase: String,
    pub error: Option<String>,
}

/// Modal state for viewing a public key.
#[derive(Debug, Clone, Default)]
pub struct PublicKeyModalState {
    pub open: bool,
    pub key_name: String,
    pub public_key_text: String,
}

/// Modal state for confirming SSH key deletion.
#[derive(Debug, Clone, Default)]
pub struct DeleteKeyConfirmState {
    pub key_name: String,
    pub key_path: PathBuf,
    pub linked_hosts: Vec<String>,
}

/// Settings modal UI state.
#[derive(Debug, Clone, Default)]
pub struct SettingsModalState {
    pub open: bool,
    pub custom_terminal_exe: String,
    pub custom_terminal_args: String,
    pub ssh_config_path_input: String,
    pub backups: Vec<BackupEntry>,
    pub pending_restore_backup: Option<BackupEntry>,
    pub show_change_password: bool,
    pub change_pw_current: String,
    pub change_pw_new: String,
    pub change_pw_confirm: String,
    pub change_pw_error: Option<String>,
    pub show_keyring_password_prompt: bool,
    pub keyring_confirm_password: String,
    pub keyring_error: Option<String>,
    pub error: Option<String>,
}

/// Headless state controller for `connmgr`.
pub struct AppState {
    pub paths: AppPaths,
    pub settings: AppSettings,
    pub catalog: I18nCatalog,
    pub active_tab: ActiveTab,
    pub editor_tab: ProfileEditorTab,
    pub search_query: String,
    pub focus_search_requested: bool,
    pub selected_host_index: Option<usize>,
    pub editor: Option<ProfileDraftForm>,
    pub editor_validation_errors: Vec<String>,
    pub pending_conflict: Option<PendingConflict>,
    pub pending_unsaved_action: Option<UnsavedAction>,
    pub confirm_delete_profile: bool,
    pub confirm_clear_password: bool,
    pub confirm_delete_key: Option<DeleteKeyConfirmState>,
    pub quick_connect: QuickConnectModalState,
    pub generate_key_modal: GenerateKeyModalState,
    pub key_passphrase_modal: KeyPassphraseModalState,
    pub public_key_modal: PublicKeyModalState,
    pub settings_modal: SettingsModalState,
    pub discovered_keys: Vec<DiscoveredKey>,
    pub banner: Option<StatusBanner>,
    pub auth_error: Option<String>,
    pub auth_notice: Option<String>,
    pub setup_password: String,
    pub setup_confirm: String,
    pub setup_keyring_opt_in: bool,
    pub unlock_password: String,
    pub active_prompt_input: String,
    pub theme_dirty: bool,
    vault_session: Option<VaultSession>,
    auth_gate: Option<AuthGateState>,
    keyring: Box<dyn KeyringBackend>,
    loaded_config: LoadedConfig,
    last_activity: Instant,
    prompt_tx: Sender<InteractivePromptRequest>,
    prompt_rx: Receiver<InteractivePromptRequest>,
    pending_prompts: VecDeque<InteractivePromptRequest>,
    active_sessions: Vec<AskpassSessionHandle>,
}

impl AppState {
    /// Initializes [`AppState`] at the current instant using the OS keyring backend.
    pub fn new(paths: AppPaths) -> Self {
        Self::with_keyring_and_now(paths, Box::new(OsKeyringBackend), Instant::now())
    }

    /// Initializes [`AppState`] with a custom [`KeyringBackend`] and starting clock.
    pub fn with_keyring_and_now(
        paths: AppPaths,
        keyring: Box<dyn KeyringBackend>,
        now: Instant,
    ) -> Self {
        let mut initial_banner = None;
        let settings = match AppSettings::load_from_path(&paths.settings_path) {
            Ok(s) => s,
            Err(err) => {
                initial_banner = Some(StatusBanner {
                    severity: StatusSeverity::Warning,
                    title: "Settings Warning".to_owned(),
                    body: Some(err.to_string()),
                });
                AppSettings::default()
            }
        };
        let catalog = I18nCatalog::load_embedded().expect("embedded locales must parse");
        let ssh_path = settings
            .ssh_config_path
            .clone()
            .unwrap_or_else(|| paths.default_ssh_config_path.clone());
        let loaded_config = match SshConfigStore::load(&ssh_path) {
            Ok(cfg) => cfg,
            Err(err) => {
                initial_banner = Some(StatusBanner {
                    severity: StatusSeverity::Error,
                    title: catalog.t(settings.locale, "errors.config_read_failed.title"),
                    body: Some(catalog.t_args(
                        settings.locale,
                        "errors.config_read_failed.body",
                        &[("error", &err.to_string())],
                    )),
                });
                LoadedConfig {
                    path: ssh_path,
                    doc: SshConfigDoc::parse(""),
                    loaded_sha256: [0u8; 32],
                    loaded_mtime: None,
                }
            }
        };

        let mut vault_session = None;
        let mut auth_error = None;
        let auth_gate = if !VaultStore::exists(&paths.vault_path) {
            Some(AuthGateState::FirstTimeSetup)
        } else if settings.use_os_keyring {
            match VaultStore::unlock_via_keyring(&paths.vault_path, keyring.as_ref()) {
                Ok(Some(session)) => {
                    vault_session = Some(session);
                    None
                }
                Ok(None) => Some(AuthGateState::Locked),
                Err(VaultError::WrongPassword) => {
                    auth_error = Some(catalog.t(settings.locale, "auth.unlock.wrong_password"));
                    Some(AuthGateState::Locked)
                }
                Err(VaultError::CorruptedFormat(_)) | Err(_) => {
                    auth_error = Some(catalog.t(settings.locale, "auth.unlock.corrupted_vault"));
                    Some(AuthGateState::Locked)
                }
            }
        } else {
            Some(AuthGateState::Locked)
        };

        let (prompt_tx, prompt_rx) = mpsc::channel();
        let mut state = Self {
            paths,
            settings,
            catalog,
            active_tab: ActiveTab::Connections,
            editor_tab: ProfileEditorTab::Basic,
            search_query: String::new(),
            focus_search_requested: false,
            selected_host_index: None,
            editor: None,
            editor_validation_errors: Vec::new(),
            pending_conflict: None,
            pending_unsaved_action: None,
            confirm_delete_profile: false,
            confirm_clear_password: false,
            confirm_delete_key: None,
            quick_connect: QuickConnectModalState::default(),
            generate_key_modal: GenerateKeyModalState::default(),
            key_passphrase_modal: KeyPassphraseModalState::default(),
            public_key_modal: PublicKeyModalState::default(),
            settings_modal: SettingsModalState::default(),
            discovered_keys: Vec::new(),
            banner: initial_banner,
            auth_error,
            auth_notice: None,
            setup_password: String::new(),
            setup_confirm: String::new(),
            setup_keyring_opt_in: false,
            unlock_password: String::new(),
            active_prompt_input: String::new(),
            theme_dirty: false,
            vault_session,
            auth_gate,
            keyring,
            loaded_config,
            last_activity: now,
            prompt_tx,
            prompt_rx,
            pending_prompts: VecDeque::new(),
            active_sessions: Vec::new(),
        };

        state.refresh_keys();
        if let Some(first_host) = state.loaded_config.doc.hosts().first() {
            state.select_host(first_host.index);
        }
        state
    }

    pub fn t(&self, key: &str) -> String {
        self.catalog.t(self.settings.locale, key)
    }

    pub fn t_args(&self, key: &str, args: &[(&str, &str)]) -> String {
        self.catalog.t_args(self.settings.locale, key, args)
    }

    pub fn auth_gate(&self) -> Option<AuthGateState> {
        self.auth_gate
    }

    pub fn is_unlocked(&self) -> bool {
        self.vault_session.is_some()
    }

    pub fn effective_ssh_config_path(&self) -> PathBuf {
        self.settings
            .ssh_config_path
            .clone()
            .unwrap_or_else(|| self.paths.default_ssh_config_path.clone())
    }

    pub fn hosts(&self) -> Vec<HostEntryView> {
        self.loaded_config.doc.hosts()
    }

    pub fn record_activity(&mut self) {
        self.record_activity_at(Instant::now());
    }

    pub fn record_activity_at(&mut self, now: Instant) {
        self.last_activity = now;
    }

    /// Creates the initial vault and unlocks it.
    pub fn setup_vault(
        &mut self,
        password: &str,
        confirm: &str,
        use_keyring: bool,
        now: Instant,
    ) -> Result<(), String> {
        if password.chars().count() < 8 {
            let msg = self.t("auth.setup.weak_error");
            self.auth_error = Some(msg.clone());
            return Err(msg);
        }
        if password != confirm {
            let msg = self.t("auth.setup.mismatch_error");
            self.auth_error = Some(msg.clone());
            return Err(msg);
        }

        let secret = SecretString::from(password);
        let session = VaultStore::initialize(&self.paths.vault_path, &secret).map_err(|e| {
            let msg = e.to_string();
            self.auth_error = Some(msg.clone());
            msg
        })?;

        if use_keyring {
            match VaultStore::store_in_keyring(self.keyring.as_ref(), &secret) {
                Ok(()) => {
                    self.settings.use_os_keyring = true;
                    let _ = self.save_settings();
                }
                Err(err) => {
                    self.settings.use_os_keyring = false;
                    self.banner = Some(StatusBanner {
                        severity: StatusSeverity::Warning,
                        title: self.t("errors.title"),
                        body: Some(err.to_string()),
                    });
                }
            }
        }

        self.vault_session = Some(session);
        self.auth_gate = None;
        self.auth_error = None;
        self.auth_notice = None;
        self.last_activity = now;
        self.setup_password.zeroize();
        self.setup_confirm.zeroize();
        self.sync_editor_vault_status();
        Ok(())
    }

    /// Unlocks an existing vault using a master password.
    pub fn unlock_vault(&mut self, password: &str, now: Instant) -> Result<(), String> {
        let secret = SecretString::from(password);
        match VaultStore::unlock(&self.paths.vault_path, &secret) {
            Ok(session) => {
                self.vault_session = Some(session);
                self.auth_gate = None;
                self.auth_error = None;
                self.auth_notice = None;
                self.last_activity = now;
                self.unlock_password.zeroize();
                self.sync_editor_vault_status();
                Ok(())
            }
            Err(VaultError::WrongPassword) => {
                let msg = self.t("auth.unlock.wrong_password");
                self.auth_error = Some(msg.clone());
                Err(msg)
            }
            Err(VaultError::CorruptedFormat(_)) | Err(_) => {
                let msg = self.t("auth.unlock.corrupted_vault");
                self.auth_error = Some(msg.clone());
                Err(msg)
            }
        }
    }

    /// Attempts unlock via the configured OS keyring backend.
    pub fn try_unlock_with_keyring(&mut self, now: Instant) -> Result<bool, String> {
        match VaultStore::unlock_via_keyring(&self.paths.vault_path, self.keyring.as_ref()) {
            Ok(Some(session)) => {
                self.vault_session = Some(session);
                self.auth_gate = None;
                self.auth_error = None;
                self.auth_notice = None;
                self.last_activity = now;
                self.unlock_password.zeroize();
                self.sync_editor_vault_status();
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(VaultError::WrongPassword) => {
                let msg = self.t("auth.unlock.wrong_password");
                self.auth_error = Some(msg.clone());
                Err(msg)
            }
            Err(err) => {
                let msg = err.to_string();
                self.auth_error = Some(msg.clone());
                Err(msg)
            }
        }
    }

    /// Locks the vault manually, dropping the in-memory session and clearing sensitive UI buffers.
    pub fn lock_vault_manually(&mut self) {
        self.lock_with_notice(self.t("auth.unlock.locked_manually"));
    }

    /// Checks inactivity auto-lock against `now`; returns `true` if the vault was locked.
    pub fn check_autolock(&mut self) -> bool {
        self.check_autolock_at(Instant::now())
    }

    /// Checks inactivity auto-lock against a supplied clock `now`.
    pub fn check_autolock_at(&mut self, now: Instant) -> bool {
        if !self.is_unlocked() || self.settings.vault_autolock_minutes == 0 {
            return false;
        }
        let timeout = Duration::from_secs(u64::from(self.settings.vault_autolock_minutes) * 60);
        if now.saturating_duration_since(self.last_activity) >= timeout {
            let minutes = self.settings.vault_autolock_minutes.to_string();
            let notice = self.t_args("auth.unlock.locked_by_inactivity", &[("minutes", &minutes)]);
            self.lock_with_notice(notice);
            return true;
        }
        false
    }

    fn lock_with_notice(&mut self, notice: String) {
        self.vault_session = None;
        self.auth_gate = Some(if VaultStore::exists(&self.paths.vault_path) {
            AuthGateState::Locked
        } else {
            AuthGateState::FirstTimeSetup
        });
        self.auth_notice = Some(notice);
        self.auth_error = None;
        self.clear_sensitive_ui_buffers();
    }

    fn clear_sensitive_ui_buffers(&mut self) {
        self.setup_password.zeroize();
        self.setup_confirm.zeroize();
        self.unlock_password.zeroize();
        self.active_prompt_input.zeroize();
        self.settings_modal.change_pw_current.zeroize();
        self.settings_modal.change_pw_new.zeroize();
        self.settings_modal.change_pw_confirm.zeroize();
        self.settings_modal.keyring_confirm_password.zeroize();
        self.generate_key_modal.passphrase.zeroize();
        self.key_passphrase_modal.passphrase.zeroize();
        self.settings_modal.open = false;
        self.settings_modal.show_change_password = false;
        self.settings_modal.show_keyring_password_prompt = false;
        self.generate_key_modal.open = false;
        self.key_passphrase_modal.open = false;
        self.public_key_modal.open = false;
        self.quick_connect.open = false;
        self.confirm_delete_profile = false;
        self.confirm_clear_password = false;
        self.confirm_delete_key = None;
        if let Some(editor) = &mut self.editor {
            editor.vault_password_input.zeroize();
            editor.vault_password_revealed = false;
            editor.vault_password_dirty = false;
            editor.vault_password_clear = false;
            editor.has_stored_vault_password = false;
        }
    }

    fn sync_editor_vault_status(&mut self) {
        if let Some(editor) = &mut self.editor {
            let alias = editor.original_alias.as_deref().unwrap_or("");
            editor.has_stored_vault_password = !alias.is_empty()
                && self
                    .vault_session
                    .as_ref()
                    .is_some_and(|v| v.has_host_password(alias));
        }
    }

    // --- Connections & Profile CRUD ---

    pub fn filtered_hosts(&self) -> Vec<HostEntryView> {
        let q = self.search_query.trim().to_ascii_lowercase();
        let all = self.loaded_config.doc.hosts();
        if q.is_empty() {
            return all;
        }
        all.into_iter()
            .filter(|h| {
                h.primary_alias.to_ascii_lowercase().contains(&q)
                    || h.draft
                        .patterns
                        .iter()
                        .any(|p| p.to_ascii_lowercase().contains(&q))
                    || h.draft
                        .hostname
                        .as_deref()
                        .is_some_and(|hn| hn.to_ascii_lowercase().contains(&q))
                    || h.draft
                        .user
                        .as_deref()
                        .is_some_and(|u| u.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }

    pub fn host_has_vault_password(&self, alias: &str) -> bool {
        self.vault_session
            .as_ref()
            .is_some_and(|v| v.has_host_password(alias))
    }

    pub fn vault_host_password(&self, alias: &str) -> Option<&SecretString> {
        self.vault_session
            .as_ref()
            .and_then(|v| v.get_host_password(alias))
    }

    pub fn key_has_vault_passphrase(&self, key_path: &Path) -> bool {
        self.vault_session
            .as_ref()
            .is_some_and(|v| v.has_key_passphrase(key_path))
    }

    pub fn start_new_profile(&mut self) {
        if let Some(ed) = &mut self.editor {
            ed.vault_password_input.zeroize();
        }
        self.selected_host_index = None;
        self.editor = Some(ProfileDraftForm::default());
        self.editor_tab = ProfileEditorTab::Basic;
        self.editor_validation_errors.clear();
    }

    pub fn select_host(&mut self, index: usize) {
        if let Some(ed) = &mut self.editor {
            ed.vault_password_input.zeroize();
        }
        self.editor_validation_errors.clear();
        let hosts = self.loaded_config.doc.hosts();
        if let Some(view) = hosts.into_iter().find(|h| h.index == index) {
            let has_pw = !view.primary_alias.is_empty()
                && self
                    .vault_session
                    .as_ref()
                    .is_some_and(|v| v.has_host_password(&view.primary_alias));
            self.selected_host_index = Some(index);
            self.editor = Some(ProfileDraftForm::from_host_view(&view, has_pw));
        }
    }

    pub fn duplicate_selected_host(&mut self) {
        let Some(index) = self.selected_host_index else {
            return;
        };
        let hosts = self.loaded_config.doc.hosts();
        let Some(view) = hosts.iter().find(|h| h.index == index) else {
            return;
        };

        let existing_aliases: BTreeSet<String> = hosts
            .iter()
            .flat_map(|h| h.draft.patterns.iter().cloned())
            .collect();
        let base = if view.primary_alias.is_empty() {
            "profile".to_owned()
        } else {
            view.primary_alias.clone()
        };
        let mut candidate = format!("{base}-copy");
        let mut counter = 2usize;
        while existing_aliases.contains(&candidate) {
            candidate = format!("{base}-copy-{counter}");
            counter += 1;
        }

        let mut form = ProfileDraftForm::from_host_view(view, false);
        form.original_index = None;
        form.original_alias = None;
        form.patterns_text = candidate;
        form.vault_password_input.zeroize();
        form.vault_password_dirty = false;
        form.vault_password_clear = false;
        form.vault_password_revealed = false;
        form.has_stored_vault_password = false;

        self.selected_host_index = None;
        self.editor = Some(form);
        self.editor_tab = ProfileEditorTab::Basic;
        self.editor_validation_errors.clear();
    }

    pub fn is_editor_dirty(&self) -> bool {
        let Some(form) = &self.editor else {
            return false;
        };
        if form.vault_password_dirty {
            return true;
        }
        let Ok(current_draft) = self.build_draft_from_form(form, false) else {
            return true;
        };
        match form.original_index {
            Some(idx) => {
                let hosts = self.loaded_config.doc.hosts();
                match hosts.into_iter().find(|h| h.index == idx) {
                    Some(view) => view.draft != current_draft,
                    None => true,
                }
            }
            None => current_draft != HostDraft::default(),
        }
    }

    pub fn request_select_host(&mut self, index: usize) {
        if self.selected_host_index == Some(index) && self.editor.is_some() {
            return;
        }
        if self.is_editor_dirty() {
            self.pending_unsaved_action = Some(UnsavedAction::SelectHost(index));
        } else {
            self.select_host(index);
        }
    }

    pub fn request_new_profile(&mut self) {
        if self.is_editor_dirty() {
            self.pending_unsaved_action = Some(UnsavedAction::NewProfile);
        } else {
            self.start_new_profile();
        }
    }

    pub fn request_duplicate_selected(&mut self) {
        if self.is_editor_dirty() {
            self.pending_unsaved_action = Some(UnsavedAction::DuplicateSelected);
        } else {
            self.duplicate_selected_host();
        }
    }

    pub fn request_connect_selected(&mut self) {
        if self.is_editor_dirty() {
            self.pending_unsaved_action = Some(UnsavedAction::ConnectSelected);
        } else {
            let _ = self.connect_selected_host();
        }
    }

    pub fn resolve_unsaved_action(&mut self, save_first: bool) {
        let Some(action) = self.pending_unsaved_action.take() else {
            return;
        };
        if save_first {
            if self.save_editor_profile(false).is_err() || self.pending_conflict.is_some() {
                return;
            }
        } else {
            self.discard_editor_changes();
        }

        match action {
            UnsavedAction::SelectHost(idx) => self.select_host(idx),
            UnsavedAction::NewProfile => self.start_new_profile(),
            UnsavedAction::DuplicateSelected => self.duplicate_selected_host(),
            UnsavedAction::ConnectSelected => {
                let _ = self.connect_selected_host();
            }
        }
    }

    pub fn cancel_unsaved_action(&mut self) {
        self.pending_unsaved_action = None;
    }

    pub fn discard_editor_changes(&mut self) {
        if let Some(idx) = self.selected_host_index {
            self.select_host(idx);
        } else if let Some(ed) = &mut self.editor {
            ed.vault_password_input.zeroize();
            self.editor = None;
        }
        self.editor_validation_errors.clear();
        self.banner = Some(StatusBanner {
            severity: StatusSeverity::Info,
            title: self.t("connections.actions.discarded_toast"),
            body: None,
        });
    }

    pub fn reveal_or_hide_editor_password(&mut self) {
        let Some(editor) = &mut self.editor else {
            return;
        };
        if editor.vault_password_revealed {
            if !editor.vault_password_dirty {
                editor.vault_password_input.zeroize();
            }
            editor.vault_password_revealed = false;
            return;
        }
        if !editor.vault_password_dirty
            && editor.has_stored_vault_password
            && !editor.vault_password_clear
            && let Some(alias) = editor.original_alias.as_deref()
            && let Some(pw) = self
                .vault_session
                .as_ref()
                .and_then(|v| v.get_host_password(alias))
        {
            editor.vault_password_input = pw.expose_secret().to_owned();
        }
        editor.vault_password_revealed = true;
    }

    pub fn clear_editor_vault_password(&mut self) {
        let Some(editor) = &mut self.editor else {
            return;
        };
        editor.vault_password_input.zeroize();
        editor.vault_password_clear = true;
        editor.vault_password_dirty = true;
        editor.vault_password_revealed = false;
        self.confirm_clear_password = false;
    }

    fn build_draft_from_form(
        &self,
        form: &ProfileDraftForm,
        enforce_required_fields: bool,
    ) -> Result<HostDraft, Vec<String>> {
        let mut errors = Vec::new();
        let patterns: Vec<String> = form
            .patterns_text
            .split_whitespace()
            .map(ToOwned::to_owned)
            .collect();

        if patterns.is_empty() {
            errors.push(self.t("connections.validation.alias_required"));
        } else {
            for pat in &patterns {
                if pat.starts_with('-') {
                    errors.push(self.t("connections.validation.alias_leading_dash"));
                }
                if pat.chars().any(char::is_control) {
                    errors.push(self.t("connections.validation.control_chars"));
                }
            }
            if enforce_required_fields {
                let existing_hosts = self.loaded_config.doc.hosts();
                for pat in &patterns {
                    let duplicate = existing_hosts.iter().any(|h| {
                        Some(h.index) != form.original_index
                            && h.draft.patterns.iter().any(|p| p == pat)
                    });
                    if duplicate {
                        errors.push(
                            self.t_args(
                                "connections.validation.alias_duplicate",
                                &[("alias", pat)],
                            ),
                        );
                    }
                }
            }
        }

        let hostname_trimmed = form.hostname.trim();
        let is_wildcard = patterns.iter().any(|p| p.contains('*') || p.contains('?'));
        if enforce_required_fields && !is_wildcard && hostname_trimmed.is_empty() {
            errors.push(self.t("connections.validation.hostname_required"));
        }

        let port = if form.port.trim().is_empty() {
            None
        } else {
            match parse_and_validate_port(&form.port) {
                Ok(p) => Some(p),
                Err(_) => {
                    errors.push(self.t("connections.validation.invalid_port"));
                    None
                }
            }
        };

        let server_alive_interval = if form.server_alive_interval.trim().is_empty() {
            None
        } else {
            match parse_and_validate_u32("ServerAliveInterval", &form.server_alive_interval) {
                Ok(v) => Some(v),
                Err(e) => {
                    errors.push(e.to_string());
                    None
                }
            }
        };

        let server_alive_count_max = if form.server_alive_count_max.trim().is_empty() {
            None
        } else {
            match parse_and_validate_u32("ServerAliveCountMax", &form.server_alive_count_max) {
                Ok(v) => Some(v),
                Err(e) => {
                    errors.push(e.to_string());
                    None
                }
            }
        };

        let connect_timeout = if form.connect_timeout.trim().is_empty() {
            None
        } else {
            match parse_and_validate_u32("ConnectTimeout", &form.connect_timeout) {
                Ok(v) => Some(v),
                Err(e) => {
                    errors.push(e.to_string());
                    None
                }
            }
        };

        let mut identity_files = Vec::new();
        let id_trimmed = form.identity_file.trim();
        if !id_trimmed.is_empty() {
            identity_files.push(id_trimmed.to_owned());
        }
        identity_files.extend(
            form.extra_identity_files
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
        );

        let mut custom_directives: Vec<(String, String)> = form
            .custom_directives
            .iter()
            .filter(|(k, v)| !k.trim().is_empty() || !v.trim().is_empty())
            .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
            .collect();
        let strict_trimmed = form.strict_host_key_checking.trim();
        if !strict_trimmed.is_empty() {
            custom_directives.push((
                "StrictHostKeyChecking".to_owned(),
                strict_trimmed.to_owned(),
            ));
        }

        let draft = HostDraft {
            patterns,
            hostname: (!hostname_trimmed.is_empty()).then(|| hostname_trimmed.to_owned()),
            user: opt_trimmed(&form.user),
            port,
            identity_files,
            identities_only: form.identities_only.then_some(true),
            proxy_jump: opt_trimmed(&form.proxy_jump),
            proxy_command: opt_trimmed(&form.proxy_command),
            forward_agent: form.forward_agent,
            server_alive_interval,
            server_alive_count_max,
            connect_timeout,
            compression: form.compression,
            local_forwards: form
                .local_forwards
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| ForwardRule {
                    bind_and_target: s.to_owned(),
                })
                .collect(),
            remote_forwards: form
                .remote_forwards
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| ForwardRule {
                    bind_and_target: s.to_owned(),
                })
                .collect(),
            dynamic_forwards: form
                .dynamic_forwards
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| ForwardRule {
                    bind_and_target: s.to_owned(),
                })
                .collect(),
            custom_directives,
        };

        if enforce_required_fields
            && errors.is_empty()
            && let Err(core_errs) = validate_host_draft(&draft)
        {
            for err in core_errs {
                errors.push(self.format_validation_error(&err));
            }
        }

        if errors.is_empty() {
            Ok(draft)
        } else {
            Err(errors)
        }
    }

    fn format_validation_error(&self, err: &ValidationError) -> String {
        match err {
            ValidationError::InvalidAlias(alias) if alias.starts_with('-') => {
                self.t("connections.validation.alias_leading_dash")
            }
            ValidationError::InvalidAlias(alias) if alias.is_empty() => {
                self.t("connections.validation.alias_required")
            }
            ValidationError::InvalidAlias(_) => self.t("connections.validation.alias_whitespace"),
            ValidationError::ControlCharInField(_) => {
                self.t("connections.validation.control_chars")
            }
            ValidationError::InvalidPort(_) => self.t("connections.validation.invalid_port"),
            _ => err.to_string(),
        }
    }

    /// Returns a live OpenSSH block preview for the active editor draft.
    pub fn raw_preview_for_editor(&self) -> Result<String, Vec<String>> {
        let Some(form) = &self.editor else {
            return Ok(String::new());
        };
        let draft = self.build_draft_from_form(form, true)?;
        let mut scratch = SshConfigDoc::parse("");
        scratch.upsert_host(None, &draft).map_err(|errs| {
            errs.iter()
                .map(|e| self.format_validation_error(e))
                .collect::<Vec<_>>()
        })?;
        Ok(scratch
            .hosts()
            .into_iter()
            .next()
            .map(|h| h.raw_block)
            .unwrap_or_default())
    }

    /// Saves the active editor profile to `~/.ssh/config` and migrates/saves its vault password.
    pub fn save_editor_profile(&mut self, force_overwrite: bool) -> Result<(), String> {
        let Some(form) = self.editor.clone() else {
            return Ok(());
        };
        if self.vault_session.is_none() {
            let msg = self.t("errors.vault_locked.body");
            self.banner = Some(StatusBanner {
                severity: StatusSeverity::Error,
                title: self.t("errors.vault_locked.title"),
                body: Some(msg.clone()),
            });
            return Err(msg);
        }

        let draft = match self.build_draft_from_form(&form, true) {
            Ok(d) => d,
            Err(errs) => {
                self.editor_validation_errors = errs.clone();
                return Err(errs.join("; "));
            }
        };
        self.editor_validation_errors.clear();

        let mut candidate = self.loaded_config.clone();
        let saved_index = candidate
            .doc
            .upsert_host(form.original_index, &draft)
            .map_err(|errs| {
                let msgs: Vec<String> = errs
                    .iter()
                    .map(|e| self.format_validation_error(e))
                    .collect();
                self.editor_validation_errors = msgs.clone();
                msgs.join("; ")
            })?;

        match SshConfigStore::save_atomic(&mut candidate, force_overwrite) {
            Ok(SaveOutcome::Saved { .. }) => {
                let new_alias = draft.patterns.first().cloned().unwrap_or_default();
                let mut vault_changed = false;
                if let Some(vault) = self.vault_session.as_mut() {
                    if let Some(old_alias) = form.original_alias.as_deref()
                        && old_alias != new_alias
                        && !form.vault_password_clear
                        && vault.rename_host(old_alias, &new_alias)
                    {
                        vault_changed = true;
                    }

                    if form.vault_password_clear {
                        if let Some(old_alias) = form.original_alias.as_deref()
                            && vault.remove_host_password(old_alias)
                        {
                            vault_changed = true;
                        }
                        if vault.remove_host_password(&new_alias) {
                            vault_changed = true;
                        }
                    } else if form.vault_password_dirty && !form.vault_password_input.is_empty() {
                        vault.set_host_password(
                            &new_alias,
                            SecretString::from(form.vault_password_input.as_str()),
                        );
                        vault_changed = true;
                    } else if form.vault_password_dirty
                        && form.vault_password_input.is_empty()
                        && vault.remove_host_password(&new_alias)
                    {
                        vault_changed = true;
                    }

                    if vault_changed && let Err(err) = vault.save() {
                        let msg = err.to_string();
                        self.banner = Some(StatusBanner {
                            severity: StatusSeverity::Error,
                            title: self.t("errors.title"),
                            body: Some(msg.clone()),
                        });
                        return Err(msg);
                    }
                }

                self.loaded_config = candidate;
                self.pending_conflict = None;
                self.refresh_keys();
                self.select_host(saved_index);
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Success,
                    title: self.t_args("connections.actions.saved_toast", &[("alias", &new_alias)]),
                    body: None,
                });
                Ok(())
            }
            Ok(SaveOutcome::ExternalConflict { disk_sha256 }) => {
                self.pending_conflict = Some(PendingConflict {
                    config_path: candidate.path,
                    disk_sha256,
                    deleting_index: None,
                    deleting_alias: None,
                });
                Ok(())
            }
            Err(err) => {
                let err_str = err.to_string();
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Error,
                    title: self.t("errors.config_write_failed.title"),
                    body: Some(
                        self.t_args("errors.config_write_failed.body", &[("error", &err_str)]),
                    ),
                });
                Err(err_str)
            }
        }
    }

    /// Deletes the currently selected profile from `~/.ssh/config` and vault.
    pub fn delete_selected_profile(&mut self, force_overwrite: bool) -> Result<(), String> {
        let Some(index) = self.selected_host_index else {
            return Ok(());
        };
        let alias = self
            .loaded_config
            .doc
            .hosts()
            .into_iter()
            .find(|h| h.index == index)
            .map(|h| h.primary_alias)
            .unwrap_or_default();

        let mut candidate = self.loaded_config.clone();
        candidate
            .doc
            .delete_host(index)
            .map_err(|e| e.to_string())?;

        match SshConfigStore::save_atomic(&mut candidate, force_overwrite) {
            Ok(SaveOutcome::Saved { .. }) => {
                if let Some(vault) = self.vault_session.as_mut()
                    && !alias.is_empty()
                    && vault.remove_host_password(&alias)
                    && let Err(err) = vault.save()
                {
                    return Err(err.to_string());
                }
                self.loaded_config = candidate;
                self.pending_conflict = None;
                self.confirm_delete_profile = false;
                if let Some(ed) = &mut self.editor {
                    ed.vault_password_input.zeroize();
                }
                self.editor = None;
                self.selected_host_index = None;
                self.refresh_keys();
                if let Some(first) = self.loaded_config.doc.hosts().first() {
                    self.select_host(first.index);
                }
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Success,
                    title: self.t_args("connections.actions.deleted_toast", &[("alias", &alias)]),
                    body: None,
                });
                Ok(())
            }
            Ok(SaveOutcome::ExternalConflict { disk_sha256 }) => {
                self.confirm_delete_profile = false;
                self.pending_conflict = Some(PendingConflict {
                    config_path: candidate.path,
                    disk_sha256,
                    deleting_index: Some(index),
                    deleting_alias: Some(alias),
                });
                Ok(())
            }
            Err(err) => {
                let err_str = err.to_string();
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Error,
                    title: self.t("errors.config_write_failed.title"),
                    body: Some(
                        self.t_args("errors.config_write_failed.body", &[("error", &err_str)]),
                    ),
                });
                Err(err_str)
            }
        }
    }

    pub fn resolve_conflict_reload(&mut self) {
        self.pending_conflict = None;
        self.reload_config_from_disk();
    }

    pub fn resolve_conflict_overwrite(&mut self) {
        let Some(conflict) = self.pending_conflict.take() else {
            return;
        };
        if let Some(del_idx) = conflict.deleting_index {
            self.selected_host_index = Some(del_idx);
            let _ = self.delete_selected_profile(true);
        } else {
            let _ = self.save_editor_profile(true);
        }
    }

    pub fn cancel_conflict(&mut self) {
        self.pending_conflict = None;
    }

    pub fn reload_config_from_disk(&mut self) {
        let path = self.effective_ssh_config_path();
        match SshConfigStore::load(&path) {
            Ok(loaded) => {
                self.loaded_config = loaded;
                self.refresh_keys();
                let current_idx = self.selected_host_index;
                let hosts = self.loaded_config.doc.hosts();
                if let Some(idx) = current_idx
                    && hosts.iter().any(|h| h.index == idx)
                {
                    self.select_host(idx);
                } else if let Some(first) = hosts.first() {
                    self.select_host(first.index);
                } else {
                    self.selected_host_index = None;
                    if let Some(ed) = &mut self.editor {
                        ed.vault_password_input.zeroize();
                    }
                    self.editor = None;
                }
            }
            Err(err) => {
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Error,
                    title: self.t("errors.config_read_failed.title"),
                    body: Some(self.t_args(
                        "errors.config_read_failed.body",
                        &[("error", &err.to_string())],
                    )),
                });
            }
        }
    }

    // --- SSH Launch & IPC Askpass ---

    pub fn connect_selected_host(&mut self) -> Result<(), String> {
        let Some(idx) = self.selected_host_index else {
            return Ok(());
        };
        let hosts = self.loaded_config.doc.hosts();
        let Some(view) = hosts.into_iter().find(|h| h.index == idx) else {
            return Ok(());
        };
        if view.is_wildcard || view.primary_alias.is_empty() {
            let msg = self.t("connections.form.wildcard_connect_hint");
            self.banner = Some(StatusBanner {
                severity: StatusSeverity::Warning,
                title: self.t("errors.title"),
                body: Some(msg.clone()),
            });
            return Err(msg);
        }
        self.launch_ssh_target(
            &view.primary_alias,
            Some(&view.primary_alias),
            &view.draft.identity_files,
        )
    }

    pub fn submit_quick_connect(&mut self) -> Result<(), String> {
        let raw = self.quick_connect.target.trim().to_owned();
        let save_as_profile = self.quick_connect.save_as_profile;
        let parsed = parse_quick_connect_target(&raw).ok_or_else(|| {
            let msg = self.t("connections.quick_connect.invalid_target");
            self.quick_connect.error = Some(msg.clone());
            msg
        })?;
        self.quick_connect.error = None;

        if save_as_profile {
            let existing: BTreeSet<String> = self
                .loaded_config
                .doc
                .hosts()
                .into_iter()
                .flat_map(|h| h.draft.patterns.into_iter())
                .collect();
            let base = sanitize_alias(&parsed.host);
            let mut alias = base.clone();
            let mut counter = 2usize;
            while existing.contains(&alias) {
                alias = format!("{base}-{counter}");
                counter += 1;
            }

            let draft = HostDraft {
                patterns: vec![alias.clone()],
                hostname: Some(parsed.host.clone()),
                user: parsed.user.clone(),
                port: parsed.port,
                ..Default::default()
            };
            let mut candidate = self.loaded_config.clone();
            let idx = candidate.doc.upsert_host(None, &draft).map_err(|errs| {
                errs.iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("; ")
            })?;
            match SshConfigStore::save_atomic(&mut candidate, false) {
                Ok(SaveOutcome::Saved { .. }) => {
                    self.loaded_config = candidate;
                    self.refresh_keys();
                    self.select_host(idx);
                    self.quick_connect.open = false;
                    self.quick_connect.target.clear();
                    return self.launch_ssh_target(&alias, Some(&alias), &[]);
                }
                Ok(SaveOutcome::ExternalConflict { disk_sha256 }) => {
                    self.pending_conflict = Some(PendingConflict {
                        config_path: candidate.path,
                        disk_sha256,
                        deleting_index: None,
                        deleting_alias: None,
                    });
                    self.quick_connect.open = false;
                    return Ok(());
                }
                Err(err) => {
                    let msg = err.to_string();
                    self.quick_connect.error = Some(msg.clone());
                    return Err(msg);
                }
            }
        }

        let target_arg = parsed.to_ssh_destination();
        self.quick_connect.open = false;
        self.quick_connect.target.clear();
        self.launch_ssh_target(&target_arg, None, &[])
    }

    fn launch_ssh_target(
        &mut self,
        ssh_destination: &str,
        vault_alias: Option<&str>,
        identity_files: &[String],
    ) -> Result<(), String> {
        let ssh_binary = PathBuf::from("ssh");
        if let Err(err) = TerminalLauncher::preflight(&ssh_binary, &self.settings.terminal) {
            let (title, body) = match &err {
                LaunchError::MissingSshBinary(_) => (
                    self.t("errors.ssh_missing.title"),
                    self.t("errors.ssh_missing.body"),
                ),
                LaunchError::NoTerminalDetected | LaunchError::MissingTerminalBinary(_) => {
                    let term_name = describe_terminal_config(&self.settings.terminal);
                    (
                        self.t("errors.terminal_missing.title"),
                        self.t_args("errors.terminal_missing.body", &[("terminal", &term_name)]),
                    )
                }
                _ => (self.t("errors.title"), err.to_string()),
            };
            self.banner = Some(StatusBanner {
                severity: StatusSeverity::Error,
                title,
                body: Some(body.clone()),
            });
            return Err(body);
        }

        let helper_exe = TerminalLauncher::resolve_helper_exe().map_err(|e| {
            let msg = e.to_string();
            self.banner = Some(StatusBanner {
                severity: StatusSeverity::Error,
                title: self.t("errors.title"),
                body: Some(msg.clone()),
            });
            msg
        })?;

        let host_password = vault_alias.and_then(|alias| {
            self.vault_session
                .as_ref()
                .and_then(|v| v.get_host_password(alias).cloned())
        });
        let key_passphrase = self.lookup_key_passphrase(identity_files);

        let plan = LaunchPlan {
            host_alias: ssh_destination.to_owned(),
            ssh_config_path: Some(self.effective_ssh_config_path()),
            ssh_binary,
            host_password,
            key_passphrase,
        };

        let handle = askpass_core::AskpassServer::start_session(plan, self.prompt_tx.clone())
            .map_err(|e| {
                let msg = e.to_string();
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Error,
                    title: self.t("errors.title"),
                    body: Some(msg.clone()),
                });
                msg
            })?;

        let cmd = TerminalLauncher::build_command(
            &self.settings.terminal,
            &helper_exe,
            &handle.session_id,
        )
        .map_err(|e| {
            let msg = e.to_string();
            self.banner = Some(StatusBanner {
                severity: StatusSeverity::Error,
                title: self.t("errors.title"),
                body: Some(msg.clone()),
            });
            msg
        })?;

        TerminalLauncher::spawn(&cmd).map_err(|e| {
            let msg = e.to_string();
            self.banner = Some(StatusBanner {
                severity: StatusSeverity::Error,
                title: self.t("errors.title"),
                body: Some(msg.clone()),
            });
            msg
        })?;

        self.active_sessions.push(handle);
        self.banner = Some(StatusBanner {
            severity: StatusSeverity::Info,
            title: self.t("connections.actions.connecting"),
            body: Some(ssh_destination.to_owned()),
        });
        Ok(())
    }

    fn lookup_key_passphrase(&self, identity_files: &[String]) -> Option<SecretString> {
        let vault = self.vault_session.as_ref()?;
        let home_dir = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf());
        for raw in identity_files {
            let expanded = expand_identity_path(raw, &self.paths.ssh_dir, home_dir.as_deref());
            if let Some(pp) = vault.get_key_passphrase(&expanded) {
                return Some(pp.clone());
            }
            if let Some(pp) = vault.get_key_passphrase(Path::new(raw)) {
                return Some(pp.clone());
            }
        }
        None
    }

    /// Polls background askpass IPC sessions and drains incoming prompts into the modal queue.
    pub fn poll_ipc(&mut self) {
        self.active_sessions.retain(|s| !s.is_finished());
        while let Ok(req) = self.prompt_rx.try_recv() {
            self.pending_prompts.push_back(req);
        }
    }

    pub fn has_live_sessions(&self) -> bool {
        !self.active_sessions.is_empty() || !self.pending_prompts.is_empty()
    }

    pub fn push_prompt(&mut self, req: InteractivePromptRequest) {
        self.pending_prompts.push_back(req);
    }

    pub fn pending_prompt_count(&self) -> usize {
        self.pending_prompts.len()
    }

    pub fn active_prompt(&self) -> Option<&InteractivePromptRequest> {
        self.pending_prompts.front()
    }

    /// Submits the user's answer/confirmation for the front prompt in the queue.
    pub fn submit_active_prompt(&mut self, confirm: bool) -> bool {
        let Some(req) = self.pending_prompts.pop_front() else {
            return false;
        };
        let response = match req.kind {
            InteractivePromptKind::HostKeyConfirm => InteractivePromptResponse::Confirm(confirm),
            InteractivePromptKind::Password | InteractivePromptKind::Otp => {
                let secret = SecretString::from(self.active_prompt_input.as_str());
                self.active_prompt_input.zeroize();
                InteractivePromptResponse::Answer(secret)
            }
        };
        let _ = req.reply_tx.send(response);
        true
    }

    /// Cancels the front prompt in the queue and zeroizes any partial input.
    pub fn cancel_active_prompt(&mut self) -> bool {
        let Some(req) = self.pending_prompts.pop_front() else {
            return false;
        };
        self.active_prompt_input.zeroize();
        let _ = req.reply_tx.send(InteractivePromptResponse::Cancel);
        true
    }

    // --- SSH Keys Workspace ---

    pub fn refresh_keys(&mut self) {
        let referenced_by: Vec<(String, PathBuf)> = self
            .loaded_config
            .doc
            .hosts()
            .into_iter()
            .flat_map(|h| {
                let alias = h.primary_alias;
                h.draft
                    .identity_files
                    .into_iter()
                    .map(move |id| (alias.clone(), PathBuf::from(id)))
            })
            .collect();
        match SshKeyManager::discover(&self.paths.ssh_dir, &referenced_by) {
            Ok(keys) => {
                self.discovered_keys = keys;
            }
            Err(err) => {
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Error,
                    title: self.t("errors.key_operation_failed.title"),
                    body: Some(self.t_args(
                        "errors.key_operation_failed.body",
                        &[("error", &err.to_string())],
                    )),
                });
            }
        }
    }

    pub fn filtered_keys(&self) -> Vec<&DiscoveredKey> {
        let q = self.search_query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.discovered_keys.iter().collect();
        }
        self.discovered_keys
            .iter()
            .filter(|k| {
                k.name.to_ascii_lowercase().contains(&q)
                    || k.algorithm.to_ascii_lowercase().contains(&q)
                    || k.comment.to_ascii_lowercase().contains(&q)
                    || k.fingerprint_sha256.to_ascii_lowercase().contains(&q)
                    || k.linked_hosts
                        .iter()
                        .any(|h| h.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }

    pub fn fix_key_permissions(&mut self, key_name: &str, private_path: &Path) {
        match SshKeyManager::fix_permissions(private_path) {
            Ok(()) => {
                self.refresh_keys();
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Success,
                    title: self.t_args("ssh_keys.actions.perms_fixed_toast", &[("name", key_name)]),
                    body: None,
                });
            }
            Err(err) => {
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Error,
                    title: self.t("errors.key_operation_failed.title"),
                    body: Some(self.t_args(
                        "errors.key_operation_failed.body",
                        &[("error", &err.to_string())],
                    )),
                });
            }
        }
    }

    pub fn read_public_key(&mut self, private_path: &Path) -> Option<String> {
        match SshKeyManager::read_public_key(private_path) {
            Ok(pub_key) => Some(pub_key),
            Err(err) => {
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Error,
                    title: self.t("errors.key_operation_failed.title"),
                    body: Some(self.t_args(
                        "errors.key_operation_failed.body",
                        &[("error", &err.to_string())],
                    )),
                });
                None
            }
        }
    }

    pub fn submit_generate_key(&mut self) -> Result<(), String> {
        let req = GenerateKeyRequest {
            ssh_dir: self.paths.ssh_dir.clone(),
            filename: self.generate_key_modal.filename.trim().to_owned(),
            algorithm: self.generate_key_modal.algorithm,
            comment: self.generate_key_modal.comment.trim().to_owned(),
            passphrase: (!self.generate_key_modal.passphrase.is_empty())
                .then(|| SecretString::from(self.generate_key_modal.passphrase.as_str())),
            overwrite: self.generate_key_modal.overwrite,
        };

        match SshKeyManager::generate(&req) {
            Ok(created) => {
                if self.generate_key_modal.save_passphrase_to_vault
                    && !self.generate_key_modal.passphrase.is_empty()
                    && let Some(vault) = self.vault_session.as_mut()
                {
                    vault.set_key_passphrase(
                        &created.private_path,
                        SecretString::from(self.generate_key_modal.passphrase.as_str()),
                    );
                    if let Err(err) = vault.save() {
                        let msg = err.to_string();
                        self.generate_key_modal.error = Some(msg.clone());
                        return Err(msg);
                    }
                }
                let alg_label = created.algorithm.clone();
                let key_name = created.name.clone();
                self.generate_key_modal.passphrase.zeroize();
                self.generate_key_modal = GenerateKeyModalState::default();
                self.refresh_keys();
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Success,
                    title: self.t_args(
                        "ssh_keys.generate.success",
                        &[("algorithm", &alg_label), ("name", &key_name)],
                    ),
                    body: None,
                });
                Ok(())
            }
            Err(KeyError::AlreadyExists(_)) => {
                self.generate_key_modal.already_exists_warning = true;
                self.generate_key_modal.error = None;
                Err("key already exists".to_owned())
            }
            Err(err) => {
                let msg = err.to_string();
                self.generate_key_modal.error = Some(msg.clone());
                Err(msg)
            }
        }
    }

    pub fn save_key_passphrase_modal(&mut self) -> Result<(), String> {
        let Some(vault) = self.vault_session.as_mut() else {
            return Err(self.t("errors.vault_locked.body"));
        };
        if self.key_passphrase_modal.passphrase.is_empty() {
            let msg = self.t("common.required");
            self.key_passphrase_modal.error = Some(msg.clone());
            return Err(msg);
        }
        vault.set_key_passphrase(
            &self.key_passphrase_modal.key_path,
            SecretString::from(self.key_passphrase_modal.passphrase.as_str()),
        );
        vault.save().map_err(|e| {
            let msg = e.to_string();
            self.key_passphrase_modal.error = Some(msg.clone());
            msg
        })?;
        let name = self.key_passphrase_modal.key_name.clone();
        self.key_passphrase_modal.passphrase.zeroize();
        self.key_passphrase_modal = KeyPassphraseModalState::default();
        self.banner = Some(StatusBanner {
            severity: StatusSeverity::Success,
            title: self.t_args("ssh_keys.passphrase_modal.saved_toast", &[("name", &name)]),
            body: None,
        });
        Ok(())
    }

    pub fn remove_key_passphrase(&mut self, key_path: &Path) {
        if let Some(vault) = self.vault_session.as_mut()
            && vault.remove_key_passphrase(key_path)
            && let Err(err) = vault.save()
        {
            self.banner = Some(StatusBanner {
                severity: StatusSeverity::Error,
                title: self.t("errors.title"),
                body: Some(err.to_string()),
            });
        }
    }

    pub fn confirm_delete_key_pair(&mut self) {
        let Some(target) = self.confirm_delete_key.take() else {
            return;
        };
        match SshKeyManager::delete_key_pair(&target.key_path) {
            Ok(()) => {
                if let Some(vault) = self.vault_session.as_mut()
                    && vault.remove_key_passphrase(&target.key_path)
                {
                    let _ = vault.save();
                }
                self.refresh_keys();
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Success,
                    title: self.t_args(
                        "ssh_keys.actions.delete_success_toast",
                        &[("name", &target.key_name)],
                    ),
                    body: None,
                });
            }
            Err(err) => {
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Error,
                    title: self.t("errors.key_operation_failed.title"),
                    body: Some(self.t_args(
                        "errors.key_operation_failed.body",
                        &[("error", &err.to_string())],
                    )),
                });
            }
        }
    }

    // --- Settings, Theme, Locale, Vault Security & Backups ---

    pub fn open_settings_modal(&mut self) {
        let (exe, args) = match &self.settings.terminal {
            TerminalConfig::Custom { executable, args } => {
                (executable.to_string_lossy().into_owned(), args.join(" "))
            }
            _ => (String::new(), "-e {exe} {args}".to_owned()),
        };
        let cfg_path = self
            .settings
            .ssh_config_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let backups =
            SshConfigStore::list_backups(&self.effective_ssh_config_path()).unwrap_or_default();

        self.settings_modal = SettingsModalState {
            open: true,
            custom_terminal_exe: exe,
            custom_terminal_args: args,
            ssh_config_path_input: cfg_path,
            backups,
            ..Default::default()
        };
    }

    pub fn set_theme_mode(&mut self, mode: ThemeMode) {
        if self.settings.theme_mode != mode {
            self.settings.theme_mode = mode;
            self.theme_dirty = true;
            let _ = self.save_settings();
        }
    }

    pub fn set_locale(&mut self, locale: LocaleCode) {
        if self.settings.locale != locale {
            self.settings.locale = locale;
            let _ = self.save_settings();
        }
    }

    pub fn set_terminal_config(&mut self, config: TerminalConfig) {
        if self.settings.terminal != config {
            self.settings.terminal = config;
            let _ = self.save_settings();
        }
    }

    pub fn apply_custom_terminal(&mut self) {
        let exe = PathBuf::from(self.settings_modal.custom_terminal_exe.trim());
        let args: Vec<String> = self
            .settings_modal
            .custom_terminal_args
            .split_whitespace()
            .map(ToOwned::to_owned)
            .collect();
        self.set_terminal_config(TerminalConfig::Custom {
            executable: exe,
            args,
        });
    }

    pub fn set_autolock_minutes(&mut self, minutes: u32) {
        if self.settings.vault_autolock_minutes != minutes {
            self.settings.vault_autolock_minutes = minutes;
            let _ = self.save_settings();
        }
    }

    pub fn disable_os_keyring(&mut self) {
        match VaultStore::clear_keyring(self.keyring.as_ref()) {
            Ok(()) => {
                self.settings.use_os_keyring = false;
                self.settings_modal.show_keyring_password_prompt = false;
                self.settings_modal.keyring_confirm_password.zeroize();
                self.settings_modal.keyring_error = None;
                let _ = self.save_settings();
            }
            Err(err) => {
                self.settings_modal.keyring_error = Some(err.to_string());
            }
        }
    }

    pub fn enable_os_keyring_with_password(&mut self, password: &str) -> Result<(), String> {
        let secret = SecretString::from(password);
        match VaultStore::unlock(&self.paths.vault_path, &secret) {
            Ok(_) => {}
            Err(VaultError::WrongPassword) => {
                let msg = self.t("auth.unlock.wrong_password");
                self.settings_modal.keyring_error = Some(msg.clone());
                return Err(msg);
            }
            Err(err) => {
                let msg = err.to_string();
                self.settings_modal.keyring_error = Some(msg.clone());
                return Err(msg);
            }
        }

        VaultStore::store_in_keyring(self.keyring.as_ref(), &secret).map_err(|e| {
            let msg = e.to_string();
            self.settings_modal.keyring_error = Some(msg.clone());
            msg
        })?;
        self.settings.use_os_keyring = true;
        self.settings_modal.show_keyring_password_prompt = false;
        self.settings_modal.keyring_confirm_password.zeroize();
        self.settings_modal.keyring_error = None;
        self.save_settings()
    }

    pub fn submit_change_master_password(&mut self) -> Result<(), String> {
        let current = self.settings_modal.change_pw_current.clone();
        let next = self.settings_modal.change_pw_new.clone();
        let confirm = self.settings_modal.change_pw_confirm.clone();

        if next.chars().count() < 8 {
            let msg = self.t("auth.setup.weak_error");
            self.settings_modal.change_pw_error = Some(msg.clone());
            return Err(msg);
        }
        if next != confirm {
            let msg = self.t("auth.setup.mismatch_error");
            self.settings_modal.change_pw_error = Some(msg.clone());
            return Err(msg);
        }

        let Some(vault) = self.vault_session.as_mut() else {
            return Err(self.t("errors.vault_locked.body"));
        };
        let next_secret = SecretString::from(next.as_str());
        let res = vault.change_master_password(&SecretString::from(current.as_str()), &next_secret);
        match res {
            Ok(()) => {
                if self.settings.use_os_keyring {
                    let _ = VaultStore::store_in_keyring(self.keyring.as_ref(), &next_secret);
                }
                self.settings_modal.change_pw_current.zeroize();
                self.settings_modal.change_pw_new.zeroize();
                self.settings_modal.change_pw_confirm.zeroize();
                self.settings_modal.change_pw_error = None;
                self.settings_modal.show_change_password = false;
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Success,
                    title: self.t("auth.change_password.success"),
                    body: None,
                });
                Ok(())
            }
            Err(VaultError::WrongPassword) => {
                let msg = self.t("auth.unlock.wrong_password");
                self.settings_modal.change_pw_error = Some(msg.clone());
                Err(msg)
            }
            Err(err) => {
                let msg = err.to_string();
                self.settings_modal.change_pw_error = Some(msg.clone());
                Err(msg)
            }
        }
    }

    pub fn apply_ssh_config_path(&mut self, custom_path: Option<PathBuf>) {
        self.settings.ssh_config_path = custom_path.filter(|p| !p.as_os_str().is_empty());
        let _ = self.save_settings();
        self.reload_config_from_disk();
        self.settings_modal.ssh_config_path_input = self
            .settings
            .ssh_config_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.settings_modal.backups =
            SshConfigStore::list_backups(&self.effective_ssh_config_path()).unwrap_or_default();
    }

    pub fn restore_backup(&mut self, entry: &BackupEntry) {
        let cfg_path = self.effective_ssh_config_path();
        match SshConfigStore::restore_backup(&cfg_path, &entry.path) {
            Ok(()) => {
                self.settings_modal.pending_restore_backup = None;
                self.reload_config_from_disk();
                self.settings_modal.backups =
                    SshConfigStore::list_backups(&cfg_path).unwrap_or_default();
                self.banner = Some(StatusBanner {
                    severity: StatusSeverity::Success,
                    title: self.t_args(
                        "settings.config.backup_restored_toast",
                        &[("name", &entry.timestamp_label)],
                    ),
                    body: None,
                });
            }
            Err(err) => {
                self.settings_modal.error = Some(err.to_string());
            }
        }
    }

    pub fn save_settings(&mut self) -> Result<(), String> {
        self.settings
            .save_to_path(&self.paths.settings_path)
            .map_err(|e| e.to_string())
    }
}

fn opt_trimmed(raw: &str) -> Option<String> {
    let t = raw.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

fn sanitize_alias(host: &str) -> String {
    let cleaned: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_start_matches('-');
    if trimmed.is_empty() {
        "quick-host".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn expand_identity_path(raw: &str, ssh_dir: &Path, home_dir: Option<&Path>) -> PathBuf {
    let expanded = if raw == "~" {
        home_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(raw))
    } else if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        home_dir
            .map(|h| h.join(rest))
            .unwrap_or_else(|| PathBuf::from(raw))
    } else {
        PathBuf::from(raw)
    };
    if expanded.is_relative() {
        ssh_dir.join(expanded)
    } else {
        expanded
    }
}

fn describe_terminal_config(config: &TerminalConfig) -> String {
    match config {
        TerminalConfig::Auto => "Auto".to_owned(),
        TerminalConfig::Preset(p) => p.display_name().to_owned(),
        TerminalConfig::Custom { executable, .. } => executable.display().to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickConnectTarget {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

impl QuickConnectTarget {
    pub fn to_ssh_destination(&self) -> String {
        match (&self.user, self.port) {
            (Some(u), Some(p)) => format!("ssh://{u}@{}:{p}", self.host),
            (None, Some(p)) => format!("ssh://{}:{p}", self.host),
            (Some(u), None) => format!("{u}@{}", self.host),
            (None, None) => self.host.clone(),
        }
    }
}

/// Parses `[user@]host[:port]` (or `[user@][ipv6]:port`) without shell syntax.
pub fn parse_quick_connect_target(raw: &str) -> Option<QuickConnectTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }

    let (user, host_port) = match trimmed.split_once('@') {
        Some((u, rest)) => {
            if u.is_empty() || u.starts_with('-') || rest.is_empty() {
                return None;
            }
            (Some(u.to_owned()), rest)
        }
        None => (None, trimmed),
    };

    let (host, port) = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let (ipv6_host, rest) = after_bracket.split_once(']')?;
        if ipv6_host.is_empty() {
            return None;
        }
        if rest.is_empty() {
            (ipv6_host.to_owned(), None)
        } else {
            let port_str = rest.strip_prefix(':')?;
            let port = parse_and_validate_port(port_str).ok()?;
            (ipv6_host.to_owned(), Some(port))
        }
    } else if host_port.matches(':').count() == 1 {
        let (h, port_str) = host_port.split_once(':')?;
        if h.is_empty() || h.starts_with('-') {
            return None;
        }
        let port = parse_and_validate_port(port_str).ok()?;
        (h.to_owned(), Some(port))
    } else if host_port.contains(':') {
        // Bare IPv6 address without port.
        (host_port.to_owned(), None)
    } else {
        if host_port.starts_with('-') {
            return None;
        }
        (host_port.to_owned(), None)
    };

    Some(QuickConnectTarget { user, host, port })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct MemoryKeyring {
        secret: Mutex<Option<SecretString>>,
    }

    impl MemoryKeyring {
        fn new() -> Self {
            Self {
                secret: Mutex::new(None),
            }
        }
    }

    impl KeyringBackend for MemoryKeyring {
        fn get_unlock_secret(
            &self,
            _account: &str,
        ) -> Result<Option<SecretString>, vault_core::VaultError> {
            Ok(self.secret.lock().expect("lock").clone())
        }

        fn set_unlock_secret(
            &self,
            _account: &str,
            secret: &SecretString,
        ) -> Result<(), vault_core::VaultError> {
            *self.secret.lock().expect("lock") = Some(secret.clone());
            Ok(())
        }

        fn delete_unlock_secret(&self, _account: &str) -> Result<(), vault_core::VaultError> {
            *self.secret.lock().expect("lock") = None;
            Ok(())
        }
    }

    fn temp_test_paths(tag: &str) -> (PathBuf, AppPaths) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "connmgr-app-state-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let ssh_dir = root.join(".ssh");
        fs::create_dir_all(&ssh_dir).expect("create ssh dir");
        let paths = AppPaths {
            settings_path: root.join("settings.toml"),
            vault_path: root.join("vault.cmv"),
            ssh_dir: ssh_dir.clone(),
            default_ssh_config_path: ssh_dir.join("config"),
        };
        (root, paths)
    }

    #[test]
    fn startup_setup_unlock_autolock_and_manual_lock() {
        let (root, paths) = temp_test_paths("auth-autolock");
        let t0 = Instant::now();
        let mut state =
            AppState::with_keyring_and_now(paths.clone(), Box::new(MemoryKeyring::new()), t0);
        assert_eq!(state.auth_gate(), Some(AuthGateState::FirstTimeSetup));
        assert!(!state.is_unlocked());

        state
            .setup_vault("master-pass-123", "master-pass-123", false, t0)
            .expect("setup vault");
        assert!(paths.vault_path.is_file());
        assert_eq!(state.auth_gate(), None);
        assert!(state.is_unlocked());

        // Advancing past default 15-minute auto-lock timeout locks the vault.
        let past_timeout = t0 + Duration::from_secs(16 * 60);
        assert!(state.check_autolock_at(past_timeout));
        assert_eq!(state.auth_gate(), Some(AuthGateState::Locked));
        assert!(!state.is_unlocked());

        // Valid password unlocks again.
        state
            .unlock_vault("master-pass-123", past_timeout)
            .expect("unlock vault");
        assert!(state.is_unlocked());
        assert_eq!(state.auth_gate(), None);

        // Manual lock returns to Locked.
        state.lock_vault_manually();
        assert_eq!(state.auth_gate(), Some(AuthGateState::Locked));
        assert!(!state.is_unlocked());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn profile_save_rename_migrates_vault_password_and_detects_conflict() {
        let (root, paths) = temp_test_paths("profile-rename-conflict");
        let t0 = Instant::now();
        let mut state =
            AppState::with_keyring_and_now(paths.clone(), Box::new(MemoryKeyring::new()), t0);
        state
            .setup_vault("master-pass-123", "master-pass-123", false, t0)
            .expect("setup vault");

        state.start_new_profile();
        {
            let editor = state.editor.as_mut().expect("editor open");
            editor.patterns_text = "prod-web".to_owned();
            editor.hostname = "10.0.1.10".to_owned();
            editor.user = "ubuntu".to_owned();
            editor.vault_password_input = "host-secret-pw".to_owned();
            editor.vault_password_dirty = true;
        }
        state.save_editor_profile(false).expect("initial save");
        assert_eq!(
            state
                .vault_host_password("prod-web")
                .map(|s| s.expose_secret()),
            Some("host-secret-pw")
        );

        // Rename Host alias and save; vault password must move to the new alias.
        let idx = state.selected_host_index.expect("selected host");
        state.select_host(idx);
        {
            let editor = state.editor.as_mut().expect("editor open");
            editor.patterns_text = "prod-web-02".to_owned();
        }
        state.save_editor_profile(false).expect("rename save");
        assert!(state.vault_host_password("prod-web").is_none());
        assert_eq!(
            state
                .vault_host_password("prod-web-02")
                .map(|s| s.expose_secret()),
            Some("host-secret-pw")
        );

        // Modify ~/.ssh/config externally and attempt another save -> pending conflict.
        fs::write(
            &paths.default_ssh_config_path,
            "# external modification\nHost other\n  HostName 192.0.2.1\n",
        )
        .expect("external modify");
        {
            let editor = state.editor.as_mut().expect("editor open");
            editor.user = "deploy".to_owned();
        }
        state
            .save_editor_profile(false)
            .expect("conflict save returns Ok with pending conflict");
        assert!(state.pending_conflict.is_some());

        // Cancel conflict preserves local editor edits and does not overwrite disk.
        state.cancel_conflict();
        assert!(state.pending_conflict.is_none());
        assert_eq!(state.editor.as_ref().expect("editor").user, "deploy");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn interactive_prompt_queue_forwards_reply_and_cancel() {
        let (root, paths) = temp_test_paths("prompt-queue");
        let t0 = Instant::now();
        let mut state = AppState::with_keyring_and_now(paths, Box::new(MemoryKeyring::new()), t0);

        let (tx1, rx1) = mpsc::sync_channel(1);
        state.push_prompt(InteractivePromptRequest {
            kind: InteractivePromptKind::HostKeyConfirm,
            prompt_text: "Continue connecting (yes/no)?".to_owned(),
            reply_tx: tx1,
        });

        let (tx2, rx2) = mpsc::sync_channel(1);
        state.push_prompt(InteractivePromptRequest {
            kind: InteractivePromptKind::Password,
            prompt_text: "user@host's password:".to_owned(),
            reply_tx: tx2,
        });

        let (tx3, rx3) = mpsc::sync_channel(1);
        state.push_prompt(InteractivePromptRequest {
            kind: InteractivePromptKind::Otp,
            prompt_text: "Verification code:".to_owned(),
            reply_tx: tx3,
        });

        assert!(state.submit_active_prompt(true));
        match rx1.recv().expect("host key response") {
            InteractivePromptResponse::Confirm(true) => {}
            other => panic!("expected Confirm(true), got {other:?}"),
        }

        state.active_prompt_input = "my-ssh-pw".to_owned();
        assert!(state.submit_active_prompt(true));
        match rx2.recv().expect("password response") {
            InteractivePromptResponse::Answer(secret) => {
                assert_eq!(secret.expose_secret(), "my-ssh-pw");
            }
            other => panic!("expected Answer, got {other:?}"),
        }
        assert!(state.active_prompt_input.is_empty());

        assert!(state.cancel_active_prompt());
        match rx3.recv().expect("cancel response") {
            InteractivePromptResponse::Cancel => {}
            other => panic!("expected Cancel, got {other:?}"),
        }
        assert!(state.active_prompt().is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn quick_connect_target_parser_validates_inputs() {
        assert_eq!(
            parse_quick_connect_target("ubuntu@10.0.1.12:2222"),
            Some(QuickConnectTarget {
                user: Some("ubuntu".to_owned()),
                host: "10.0.1.12".to_owned(),
                port: Some(2222),
            })
        );
        assert_eq!(
            parse_quick_connect_target("bastion"),
            Some(QuickConnectTarget {
                user: None,
                host: "bastion".to_owned(),
                port: None,
            })
        );
        assert!(parse_quick_connect_target("-oProxyCommand=bad").is_none());
        assert!(parse_quick_connect_target("user@host:99999").is_none());
        assert!(parse_quick_connect_target("user@host with spaces").is_none());
    }

    #[test]
    fn startup_keyring_autounlock_and_conflict_resolution_work() {
        let (root, paths) = temp_test_paths("keyring-and-conflict-resolve");
        let t0 = Instant::now();
        let keyring_secret = ArcMutexKeyring::new();

        {
            let mut state =
                AppState::with_keyring_and_now(paths.clone(), Box::new(keyring_secret.clone()), t0);
            state
                .setup_vault("master-pass-123", "master-pass-123", true, t0)
                .expect("setup with keyring");
            assert!(state.settings.use_os_keyring);
        }

        // Next startup should auto-unlock via keyring without showing Locked gate.
        let mut state2 =
            AppState::with_keyring_and_now(paths.clone(), Box::new(keyring_secret), t0);
        assert!(state2.is_unlocked());
        assert_eq!(state2.auth_gate(), None);

        state2.start_new_profile();
        if let Some(ed) = &mut state2.editor {
            ed.patterns_text = "alpha".to_owned();
            ed.hostname = "10.0.0.5".to_owned();
        }
        state2.save_editor_profile(false).expect("save alpha");

        // External write creates conflict; Overwrite writes our changes cleanly.
        fs::write(
            &paths.default_ssh_config_path,
            "Host external\n  HostName 10.9.9.9\n",
        )
        .expect("external write");
        if let Some(ed) = &mut state2.editor {
            ed.user = "admin".to_owned();
        }
        state2.save_editor_profile(false).expect("detect conflict");
        assert!(state2.pending_conflict.is_some());
        state2.resolve_conflict_overwrite();
        assert!(state2.pending_conflict.is_none());
        let saved_hosts = state2.hosts();
        assert_eq!(saved_hosts.len(), 1);
        assert_eq!(saved_hosts[0].draft.user.as_deref(), Some("admin"));

        let _ = fs::remove_dir_all(&root);
    }

    #[derive(Clone)]
    struct ArcMutexKeyring {
        secret: std::sync::Arc<Mutex<Option<SecretString>>>,
    }

    impl ArcMutexKeyring {
        fn new() -> Self {
            Self {
                secret: std::sync::Arc::new(Mutex::new(None)),
            }
        }
    }

    impl KeyringBackend for ArcMutexKeyring {
        fn get_unlock_secret(
            &self,
            _account: &str,
        ) -> Result<Option<SecretString>, vault_core::VaultError> {
            Ok(self.secret.lock().expect("lock").clone())
        }

        fn set_unlock_secret(
            &self,
            _account: &str,
            secret: &SecretString,
        ) -> Result<(), vault_core::VaultError> {
            *self.secret.lock().expect("lock") = Some(secret.clone());
            Ok(())
        }

        fn delete_unlock_secret(&self, _account: &str) -> Result<(), vault_core::VaultError> {
            *self.secret.lock().expect("lock") = None;
            Ok(())
        }
    }
}
