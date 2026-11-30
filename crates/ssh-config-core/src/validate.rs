//! Pre-write validation for OpenSSH host drafts and directives.

use std::fmt;

use crate::{ForwardRule, HostDraft};

/// Validation error surfaced before mutating or writing `~/.ssh/config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// A `Host` pattern is empty, contains whitespace, or starts with `-`.
    InvalidAlias(String),
    /// A field contains `\r`, `\n`, `\0`, or another control character.
    ControlCharInField(&'static str),
    /// A `Port` value is outside `1..=65535` or not a valid integer.
    InvalidPort(String),
    /// A numeric option (e.g. `ServerAliveInterval`, `ConnectTimeout`) is invalid.
    InvalidNumericField(&'static str),
    /// A `LocalForward`, `RemoteForward`, or `DynamicForward` specification is malformed.
    InvalidForwardRule(&'static str),
    /// A custom directive has an empty key.
    EmptyDirectiveKey,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAlias(alias) => write!(f, "invalid host alias '{alias}'"),
            Self::ControlCharInField(field) => {
                write!(f, "control character not allowed in '{field}'")
            }
            Self::InvalidPort(port) => write!(f, "invalid port '{port}' (expected 1..=65535)"),
            Self::InvalidNumericField(field) => {
                write!(f, "invalid numeric value for '{field}'")
            }
            Self::InvalidForwardRule(field) => {
                write!(f, "invalid forwarding rule for '{field}'")
            }
            Self::EmptyDirectiveKey => write!(f, "custom directive key cannot be empty"),
        }
    }
}

impl std::error::Error for ValidationError {}

/// Parses and validates a port string in `1..=65535`.
pub fn parse_and_validate_port(raw: &str) -> Result<u16, ValidationError> {
    if raw.chars().any(char::is_control) {
        return Err(ValidationError::InvalidPort(raw.to_owned()));
    }
    let trimmed = raw.trim();
    match trimmed.parse::<u16>() {
        Ok(port) if port >= 1 => Ok(port),
        _ => Err(ValidationError::InvalidPort(raw.to_owned())),
    }
}

/// Parses and validates an unsigned integer field.
pub fn parse_and_validate_u32(field: &'static str, raw: &str) -> Result<u32, ValidationError> {
    if raw.chars().any(char::is_control) {
        return Err(ValidationError::ControlCharInField(field));
    }
    raw.trim()
        .parse::<u32>()
        .map_err(|_| ValidationError::InvalidNumericField(field))
}

/// Validates all fields of a [`HostDraft`] before CST mutation or serialization.
pub fn validate_host_draft(draft: &HostDraft) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();

    if draft.patterns.is_empty() {
        errors.push(ValidationError::InvalidAlias(String::new()));
    }
    for pattern in &draft.patterns {
        if has_control_char(pattern) {
            errors.push(ValidationError::ControlCharInField("Host"));
        } else if pattern.is_empty()
            || pattern.starts_with('-')
            || pattern.chars().any(char::is_whitespace)
        {
            errors.push(ValidationError::InvalidAlias(pattern.clone()));
        }
    }

    check_optional_control(&draft.hostname, "HostName", &mut errors);
    check_optional_control(&draft.user, "User", &mut errors);
    check_optional_control(&draft.proxy_jump, "ProxyJump", &mut errors);
    check_optional_control(&draft.proxy_command, "ProxyCommand", &mut errors);

    if let Some(0) = draft.port {
        errors.push(ValidationError::InvalidPort("0".to_owned()));
    }

    for identity in &draft.identity_files {
        if has_control_char(identity) {
            errors.push(ValidationError::ControlCharInField("IdentityFile"));
        }
    }

    validate_forward_list(&draft.local_forwards, "LocalForward", false, &mut errors);
    validate_forward_list(&draft.remote_forwards, "RemoteForward", false, &mut errors);
    validate_forward_list(&draft.dynamic_forwards, "DynamicForward", true, &mut errors);

    for (key, value) in &draft.custom_directives {
        if key.trim().is_empty() {
            errors.push(ValidationError::EmptyDirectiveKey);
            continue;
        }
        if key
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '=')
        {
            errors.push(ValidationError::ControlCharInField("CustomDirectiveKey"));
        }
        if has_control_char(value) {
            errors.push(ValidationError::ControlCharInField("CustomDirectiveValue"));
            continue;
        }

        if key.eq_ignore_ascii_case("port") {
            if let Err(err) = parse_and_validate_port(value) {
                errors.push(err);
            }
        } else if key.eq_ignore_ascii_case("serveraliveinterval") {
            if let Err(err) = parse_and_validate_u32("ServerAliveInterval", value) {
                errors.push(err);
            }
        } else if key.eq_ignore_ascii_case("serveralivecountmax") {
            if let Err(err) = parse_and_validate_u32("ServerAliveCountMax", value) {
                errors.push(err);
            }
        } else if key.eq_ignore_ascii_case("connecttimeout") {
            if let Err(err) = parse_and_validate_u32("ConnectTimeout", value) {
                errors.push(err);
            }
        } else if key.eq_ignore_ascii_case("localforward") {
            validate_forward_rule("LocalForward", value, false, &mut errors);
        } else if key.eq_ignore_ascii_case("remoteforward") {
            validate_forward_rule("RemoteForward", value, false, &mut errors);
        } else if key.eq_ignore_ascii_case("dynamicforward") {
            validate_forward_rule("DynamicForward", value, true, &mut errors);
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn has_control_char(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn check_optional_control(
    value: &Option<String>,
    field: &'static str,
    errors: &mut Vec<ValidationError>,
) {
    if let Some(text) = value
        && has_control_char(text)
    {
        errors.push(ValidationError::ControlCharInField(field));
    }
}

fn validate_forward_list(
    rules: &[ForwardRule],
    field: &'static str,
    dynamic_only: bool,
    errors: &mut Vec<ValidationError>,
) {
    for rule in rules {
        if has_control_char(&rule.bind_and_target) {
            errors.push(ValidationError::ControlCharInField(field));
        } else {
            validate_forward_rule(field, &rule.bind_and_target, dynamic_only, errors);
        }
    }
}

fn validate_forward_rule(
    field: &'static str,
    spec: &str,
    dynamic_only: bool,
    errors: &mut Vec<ValidationError>,
) {
    let tokens: Vec<&str> = spec.split_whitespace().collect();
    let valid = if dynamic_only {
        tokens.len() == 1 && is_valid_bind_port(tokens[0])
    } else {
        tokens.len() == 2 && is_valid_bind_port(tokens[0]) && is_valid_host_port(tokens[1])
    };
    if !valid {
        errors.push(ValidationError::InvalidForwardRule(field));
    }
}

fn is_valid_port_str(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && matches!(port.parse::<u16>(), Ok(p) if p >= 1)
}

fn is_valid_bind_port(spec: &str) -> bool {
    if spec.is_empty() {
        return false;
    }
    if !spec.contains(':') {
        return is_valid_port_str(spec);
    }
    is_valid_host_port(spec)
}

fn is_valid_host_port(spec: &str) -> bool {
    if let Some(rest) = spec.strip_prefix('[') {
        let Some((host, port)) = rest.split_once("]:") else {
            return false;
        };
        return !host.is_empty()
            && !host.chars().any(char::is_whitespace)
            && is_valid_port_str(port);
    }
    let Some((host, port)) = spec.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && !host.contains(':')
        && !host.chars().any(char::is_whitespace)
        && is_valid_port_str(port)
}
