//! Style-hygiene gate ensuring view and component modules never hardcode inline styles.

use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN_PATTERNS: &[&str] = &[
    "Color32::from_",
    "Color32::BLACK",
    "Color32::WHITE",
    "Visuals::",
    "FontId::",
    "Margin::same",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct StyleViolation {
    file: PathBuf,
    line_number: usize,
    rule: String,
    line_preview: String,
}

fn find_hex_color_literal(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'#' {
            continue;
        }
        let rest = &bytes[idx + 1..];
        if rest.len() < 6 {
            continue;
        }
        if !rest[..6].iter().all(u8::is_ascii_hexdigit) {
            continue;
        }
        let hex_len = if rest.len() >= 8 && rest[6..8].iter().all(u8::is_ascii_hexdigit) {
            8
        } else {
            6
        };
        let next_is_ident = rest
            .get(hex_len)
            .is_some_and(|ch| ch.is_ascii_alphanumeric() || *ch == b'_');
        if !next_is_ident {
            return Some(&line[idx..idx + 1 + hex_len]);
        }
    }
    None
}

fn scan_source_str(path: &Path, source: &str) -> Vec<StyleViolation> {
    let mut violations = Vec::new();
    for (zero_idx, line) in source.lines().enumerate() {
        let line_number = zero_idx + 1;
        for &pattern in FORBIDDEN_PATTERNS {
            if line.contains(pattern) {
                violations.push(StyleViolation {
                    file: path.to_path_buf(),
                    line_number,
                    rule: format!("forbidden inline style token `{pattern}`"),
                    line_preview: line.trim().to_owned(),
                });
            }
        }
        if let Some(hex) = find_hex_color_literal(line) {
            violations.push(StyleViolation {
                file: path.to_path_buf(),
                line_number,
                rule: format!("forbidden hex color literal `{hex}`"),
                line_preview: line.trim().to_owned(),
            });
        }
    }
    violations
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn scan_directory(dir: &Path) -> Vec<StyleViolation> {
    let mut files = Vec::new();
    collect_rs_files(dir, &mut files).expect("scan directory for .rs files");
    files.sort();

    let mut violations = Vec::new();
    for file in files {
        let source = fs::read_to_string(&file).expect("read rust source file");
        violations.extend(scan_source_str(&file, &source));
    }
    violations
}

fn assert_no_violations(dir: &Path) {
    let violations = scan_directory(dir);
    if !violations.is_empty() {
        let details = violations
            .iter()
            .map(|v| {
                format!(
                    "  {}:{}: {} -> {}",
                    v.file.display(),
                    v.line_number,
                    v.rule,
                    v.line_preview
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        panic!("Style hygiene violations detected:\n{details}");
    }
}

#[test]
fn style_hygiene_rejects_inline_styling_in_views() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let views_dir = manifest_dir.join("src").join("views");
    // Before Task 10 adds `src/views/`, this cleanly passes with 0 files; once views exist,
    // every `.rs` file under `src/views/**` is enforced.
    assert_no_violations(&views_dir);

    let components_dir = manifest_dir.join("src").join("components");
    assert_no_violations(&components_dir);
}

#[test]
fn style_hygiene_scanner_catches_synthetic_violations() {
    let synthetic_bad = r##"
#[derive(Debug)]
struct BadView;

impl BadView {
    fn render() {
        let _a = Color32::from_rgb(1, 2, 3);
        let _b = Color32::BLACK;
        let _c = Color32::WHITE;
        let _d = Visuals::dark();
        let _e = FontId::proportional(14.0);
        let _f = Margin::same(8);
        let _g = "#1677ff";
        let _h = "#1677ffaa";
    }
}
"##;

    let violations = scan_source_str(Path::new("synthetic_bad.rs"), synthetic_bad);
    assert_eq!(
        violations.len(),
        8,
        "expected all 8 synthetic violations to be caught, got: {violations:#?}"
    );

    let synthetic_clean = r##"
#![allow(dead_code)]
#[derive(Debug)]
struct CleanView;

impl CleanView {
    fn render(ui: &mut egui::Ui, theme: &app_ui::theme::AntTheme) {
        let _bg = theme.bg_container();
        let _font = theme.font_base();
        let _margin = theme.margin_md();
        let _url = "https://ant.design/#components";
    }
}
"##;

    let clean_violations = scan_source_str(Path::new("synthetic_clean.rs"), synthetic_clean);
    assert!(
        clean_violations.is_empty(),
        "clean code with attributes must pass, got: {clean_violations:#?}"
    );
}
