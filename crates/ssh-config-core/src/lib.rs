//! Lossless OpenSSH config CST parser, validator, and atomic writer.

pub mod cst;
pub mod store;
pub mod validate;

pub use cst::{ForwardRule, HostDraft, HostEntryView, SshConfigDoc};
pub use store::{BackupEntry, ConfigError, LoadedConfig, SaveOutcome, SshConfigStore};
pub use validate::{
    ValidationError, parse_and_validate_port, parse_and_validate_u32, validate_host_draft,
};
