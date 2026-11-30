//! Localization catalog for `connmgr`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_yaml::Value;

const EMBEDDED_DEFAULT_YAML: &str = include_str!("../../../locales/Default.yml");
const EMBEDDED_ID_ID_YAML: &str = include_str!("../../../locales/id-id.yml");

/// Supported localization codes for `connmgr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LocaleCode {
    /// English default and fallback locale (`locales/Default.yml`).
    #[default]
    #[serde(rename = "default")]
    Default,
    /// Indonesian locale (`locales/id-id.yml`).
    #[serde(rename = "id-id")]
    IdId,
}

impl LocaleCode {
    /// All supported locales in display order.
    pub const ALL: [Self; 2] = [Self::Default, Self::IdId];

    /// Canonical string identifier for this locale.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::IdId => "id-id",
        }
    }

    /// Expected YAML filename inside a `locales/` directory.
    pub const fn filename(&self) -> &'static str {
        match self {
            Self::Default => "Default.yml",
            Self::IdId => "id-id.yml",
        }
    }

    /// Parses a locale code string (`"default"` or `"id-id"`, case-insensitive).
    pub fn from_code(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "default" => Some(Self::Default),
            "id-id" => Some(Self::IdId),
            _ => None,
        }
    }
}

/// Errors produced when loading or parsing localization catalogs.
#[derive(Debug)]
pub enum I18nError {
    /// Reading an override YAML file failed.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// Parsing YAML syntax failed.
    Yaml {
        source_name: String,
        source: serde_yaml::Error,
    },
    /// Top-level YAML value was not a mapping.
    InvalidRoot { source_name: String },
    /// A YAML mapping contained a non-string key.
    NonStringKey { source_name: String, prefix: String },
    /// A YAML mapping contained an empty key.
    EmptyKey { source_name: String, prefix: String },
    /// A YAML leaf value was not a string.
    NonStringLeaf { source_name: String, key: String },
}

impl fmt::Display for I18nError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(
                    f,
                    "failed to read locale file '{}': {source}",
                    path.display()
                )
            }
            Self::Yaml {
                source_name,
                source,
            } => write!(f, "failed to parse locale YAML '{source_name}': {source}"),
            Self::InvalidRoot { source_name } => {
                write!(f, "locale YAML '{source_name}' root must be a mapping")
            }
            Self::NonStringKey {
                source_name,
                prefix,
            } => write!(
                f,
                "locale YAML '{source_name}' has a non-string key under '{prefix}'"
            ),
            Self::EmptyKey {
                source_name,
                prefix,
            } => write!(
                f,
                "locale YAML '{source_name}' has an empty key under '{prefix}'"
            ),
            Self::NonStringLeaf { source_name, key } => write!(
                f,
                "locale YAML '{source_name}' leaf '{key}' must be a string"
            ),
        }
    }
}

impl std::error::Error for I18nError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Yaml { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Flattened dot-key localization catalog with fallback from selected locale to `Default`.
#[derive(Debug, Clone)]
pub struct I18nCatalog {
    default_entries: BTreeMap<String, String>,
    id_id_entries: BTreeMap<String, String>,
}

impl I18nCatalog {
    /// Loads the compile-time embedded `Default.yml` and `id-id.yml` catalogs.
    pub fn load_embedded() -> Result<Self, I18nError> {
        Self::from_yaml_strs(EMBEDDED_DEFAULT_YAML, EMBEDDED_ID_ID_YAML)
    }

    /// Parses two YAML strings into a catalog (`Default` and `id-id`).
    pub fn from_yaml_strs(default_yaml: &str, id_id_yaml: &str) -> Result<Self, I18nError> {
        let default_entries = parse_yaml_to_flat_map(default_yaml, "Default.yml")?;
        let id_id_entries = parse_yaml_to_flat_map(id_id_yaml, "id-id.yml")?;
        Ok(Self {
            default_entries,
            id_id_entries,
        })
    }

    /// Loads embedded catalogs and overlays any `Default.yml` / `id-id.yml` files found in `dir`.
    pub fn load_with_override_dir(dir: &Path) -> Result<Self, I18nError> {
        let mut catalog = Self::load_embedded()?;
        for locale in LocaleCode::ALL {
            let path = dir.join(locale.filename());
            match std::fs::read_to_string(&path) {
                Ok(contents) => {
                    let overrides = parse_yaml_to_flat_map(&contents, &path.display().to_string())?;
                    catalog.entries_mut(locale).extend(overrides);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => return Err(I18nError::Io { path, source }),
            }
        }
        Ok(catalog)
    }

    /// Returns the flattened key-value map for the given locale.
    pub fn entries(&self, locale: LocaleCode) -> &BTreeMap<String, String> {
        match locale {
            LocaleCode::Default => &self.default_entries,
            LocaleCode::IdId => &self.id_id_entries,
        }
    }

    fn entries_mut(&mut self, locale: LocaleCode) -> &mut BTreeMap<String, String> {
        match locale {
            LocaleCode::Default => &mut self.default_entries,
            LocaleCode::IdId => &mut self.id_id_entries,
        }
    }

    /// Looks up `key` in `locale`, falling back to `Default`, then to the raw `key` itself.
    pub fn t(&self, locale: LocaleCode, key: &str) -> String {
        if locale != LocaleCode::Default
            && let Some(value) = self.entries(locale).get(key)
        {
            return value.clone();
        }
        if let Some(value) = self.default_entries.get(key) {
            return value.clone();
        }
        key.to_owned()
    }

    /// Looks up `key` in `locale` (with fallback) and interpolates `{name}` placeholders in a single pass.
    pub fn t_args(&self, locale: LocaleCode, key: &str, args: &[(&str, &str)]) -> String {
        let template = self.t(locale, key);
        interpolate(&template, args)
    }
}

fn parse_yaml_to_flat_map(
    yaml: &str,
    source_name: &str,
) -> Result<BTreeMap<String, String>, I18nError> {
    let value: Value = serde_yaml::from_str(yaml).map_err(|source| I18nError::Yaml {
        source_name: source_name.to_owned(),
        source,
    })?;
    let Value::Mapping(root) = value else {
        return Err(I18nError::InvalidRoot {
            source_name: source_name.to_owned(),
        });
    };
    let mut out = BTreeMap::new();
    flatten_mapping(&root, "", source_name, &mut out)?;
    Ok(out)
}

fn flatten_mapping(
    mapping: &serde_yaml::Mapping,
    prefix: &str,
    source_name: &str,
    out: &mut BTreeMap<String, String>,
) -> Result<(), I18nError> {
    for (raw_key, value) in mapping {
        let Value::String(segment) = raw_key else {
            return Err(I18nError::NonStringKey {
                source_name: source_name.to_owned(),
                prefix: prefix.to_owned(),
            });
        };
        if segment.is_empty() {
            return Err(I18nError::EmptyKey {
                source_name: source_name.to_owned(),
                prefix: prefix.to_owned(),
            });
        }
        let full_key = if prefix.is_empty() {
            segment.clone()
        } else {
            format!("{prefix}.{segment}")
        };
        match value {
            Value::Mapping(child) => flatten_mapping(child, &full_key, source_name, out)?,
            Value::String(text) => {
                out.insert(full_key, text.clone());
            }
            _ => {
                return Err(I18nError::NonStringLeaf {
                    source_name: source_name.to_owned(),
                    key: full_key,
                });
            }
        }
    }
    Ok(())
}

/// Replaces `{var}` placeholders in a single left-to-right pass so replacement
/// values containing `{...}` are never re-interpolated.
fn interpolate(template: &str, args: &[(&str, &str)]) -> String {
    if args.is_empty() || !template.contains('{') {
        return template.to_owned();
    }

    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('}') {
            let name = &after_open[..close];
            if !name.is_empty()
                && !name.contains('{')
                && !name.chars().any(char::is_whitespace)
                && let Some((_, val)) = args.iter().find(|(k, _)| *k == name)
            {
                out.push_str(val);
                rest = &after_open[close + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after_open;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn extract_placeholders(template: &str) -> BTreeSet<String> {
        let mut placeholders = BTreeSet::new();
        let mut rest = template;
        while let Some(start) = rest.find('{') {
            let after_open = &rest[start + 1..];
            if let Some(end) = after_open.find('}') {
                let candidate = &after_open[..end];
                if !candidate.is_empty()
                    && !candidate.contains('{')
                    && !candidate.chars().any(char::is_whitespace)
                {
                    placeholders.insert(candidate.to_owned());
                    rest = &after_open[end + 1..];
                    continue;
                }
            }
            rest = after_open;
        }
        placeholders
    }

    #[test]
    fn embedded_locales_have_exact_key_and_placeholder_parity() {
        let catalog = I18nCatalog::load_embedded().expect("embedded locales should parse");
        let default_entries = catalog.entries(LocaleCode::Default);
        let id_entries = catalog.entries(LocaleCode::IdId);

        assert!(
            !default_entries.is_empty(),
            "Default.yml must contain translation keys"
        );

        let default_keys: BTreeSet<&String> = default_entries.keys().collect();
        let id_keys: BTreeSet<&String> = id_entries.keys().collect();
        assert_eq!(
            default_keys, id_keys,
            "Default.yml and id-id.yml must have identical key sets"
        );

        for (key, default_val) in default_entries {
            let id_val = &id_entries[key];
            assert_eq!(
                extract_placeholders(default_val),
                extract_placeholders(id_val),
                "Placeholder mismatch for key '{key}'"
            );
        }
    }

    #[test]
    fn t_interpolates_named_args() {
        let catalog = I18nCatalog::load_embedded().expect("embedded locales should parse");
        let rendered = catalog.t_args(
            LocaleCode::IdId,
            "confirm.delete_key.body",
            &[("name", "id_ed25519"), ("count", "2")],
        );
        assert!(rendered.contains("id_ed25519"), "got: {rendered}");
        assert!(rendered.contains('2'), "got: {rendered}");
        assert!(!rendered.contains("{name}"), "got: {rendered}");
        assert!(!rendered.contains("{count}"), "got: {rendered}");
    }

    #[test]
    fn t_falls_back_from_selected_to_default_to_raw_key() {
        let default_yaml = "nav:\n  connections: Connections\n  only_default: Fallback Value\n";
        let id_yaml = "nav:\n  connections: Koneksi\n";
        let catalog =
            I18nCatalog::from_yaml_strs(default_yaml, id_yaml).expect("test yaml should parse");

        assert_eq!(catalog.t(LocaleCode::IdId, "nav.connections"), "Koneksi");
        assert_eq!(
            catalog.t(LocaleCode::IdId, "nav.only_default"),
            "Fallback Value"
        );
        assert_eq!(
            catalog.t(LocaleCode::IdId, "missing.unknown.key"),
            "missing.unknown.key"
        );
    }

    #[test]
    fn override_dir_replaces_embedded_strings() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "i18n-core-override-{}-{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(dir.join("Default.yml"), "app:\n  name: Custom Connmgr\n")
            .expect("write override");

        let catalog = I18nCatalog::load_with_override_dir(&dir).expect("load override dir");
        assert_eq!(catalog.t(LocaleCode::Default, "app.name"), "Custom Connmgr");
        assert_ne!(
            catalog.t(LocaleCode::Default, "nav.connections"),
            "nav.connections"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locale_code_round_trips_and_serializes() {
        assert_eq!(LocaleCode::default(), LocaleCode::Default);
        assert_eq!(LocaleCode::Default.code(), "default");
        assert_eq!(LocaleCode::IdId.code(), "id-id");
        assert_eq!(LocaleCode::from_code("default"), Some(LocaleCode::Default));
        assert_eq!(LocaleCode::from_code("Default"), Some(LocaleCode::Default));
        assert_eq!(LocaleCode::from_code("id-id"), Some(LocaleCode::IdId));
        assert_eq!(LocaleCode::from_code("unknown"), None);

        let serialized = serde_yaml::to_string(&LocaleCode::IdId).expect("serialize");
        assert_eq!(serialized.trim(), "id-id");
        let deserialized: LocaleCode = serde_yaml::from_str(&serialized).expect("deserialize");
        assert_eq!(deserialized, LocaleCode::IdId);
    }

    #[test]
    fn t_args_avoids_double_substitution_and_rejects_invalid_yaml() {
        let catalog = I18nCatalog::from_yaml_strs("msg: \"{a} -> {b}\"\n", "msg: \"{a} -> {b}\"\n")
            .expect("valid yaml");
        let rendered = catalog.t_args(
            LocaleCode::Default,
            "msg",
            &[("a", "{b}"), ("b", "value"), ("unused", "x")],
        );
        assert_eq!(rendered, "{b} -> value");

        let err = I18nCatalog::from_yaml_strs("msg: 123\n", "msg: ok\n")
            .expect_err("non-string leaf must fail");
        assert!(matches!(err, I18nError::NonStringLeaf { .. }));
    }
}
