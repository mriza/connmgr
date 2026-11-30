//! Typed Ant Design design tokens for `connmgr`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

const EMBEDDED_LIGHT_JSON: &str = include_str!("../../../assets/tokens/ant-design.light.json");
const EMBEDDED_DARK_JSON: &str = include_str!("../../../assets/tokens/ant-design.dark.json");

/// Supported theme variants for `connmgr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeVariant {
    /// Light theme (`assets/tokens/ant-design.light.json`).
    #[default]
    Light,
    /// Dark theme (`assets/tokens/ant-design.dark.json`).
    Dark,
}

impl ThemeVariant {
    /// All supported theme variants.
    pub const ALL: [Self; 2] = [Self::Light, Self::Dark];
}

/// Errors produced when parsing or validating design token files.
#[derive(Debug)]
pub enum TokenError {
    /// A hex color string did not match `#RRGGBB` or `#RRGGBBAA`.
    InvalidHexColor(String),
    /// JSON parsing or schema validation failed.
    Json(serde_json::Error),
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHexColor(value) => {
                write!(
                    f,
                    "invalid hex color '{value}'; expected #RRGGBB or #RRGGBBAA"
                )
            }
            Self::Json(err) => write!(f, "failed to parse design tokens JSON: {err}"),
        }
    }
}

impl std::error::Error for TokenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(err) => Some(err),
            Self::InvalidHexColor(_) => None,
        }
    }
}

impl From<serde_json::Error> for TokenError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

/// 8-bit sRGB + alpha color parsed from `#RRGGBB` or `#RRGGBBAA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HexColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl HexColor {
    /// Constructs a [`HexColor`] from raw RGBA components.
    pub const fn from_rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Parses a `#RRGGBB` or `#RRGGBBAA` hex color string.
    pub fn from_hex(raw: &str) -> Result<Self, TokenError> {
        let Some(hex) = raw.strip_prefix('#') else {
            return Err(TokenError::InvalidHexColor(raw.to_owned()));
        };
        if (hex.len() != 6 && hex.len() != 8) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(TokenError::InvalidHexColor(raw.to_owned()));
        }

        let parse_byte = |start: usize| {
            u8::from_str_radix(&hex[start..start + 2], 16)
                .map_err(|_| TokenError::InvalidHexColor(raw.to_owned()))
        };

        let r = parse_byte(0)?;
        let g = parse_byte(2)?;
        let b = parse_byte(4)?;
        let a = if hex.len() == 8 { parse_byte(6)? } else { 0xff };
        Ok(Self { r, g, b, a })
    }

    /// Computes WCAG 2.1 relative luminance in `[0.0, 1.0]` from the sRGB channels.
    pub fn relative_luminance(&self) -> f32 {
        fn channel_linear(channel: u8) -> f32 {
            let c = f32::from(channel) / 255.0;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        }

        0.2126 * channel_linear(self.r)
            + 0.7152 * channel_linear(self.g)
            + 0.0722 * channel_linear(self.b)
    }

    /// Returns `[r, g, b, a]` as an array.
    pub const fn to_rgba_array(&self) -> [u8; 4] {
        [self.r, self.g, self.b, self.a]
    }
}

impl fmt::Display for HexColor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.a == 0xff {
            write!(f, "#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
        } else {
            write!(
                f,
                "#{:02x}{:02x}{:02x}{:02x}",
                self.r, self.g, self.b, self.a
            )
        }
    }
}

impl Serialize for HexColor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for HexColor {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HexColorVisitor;

        impl de::Visitor<'_> for HexColorVisitor {
            type Value = HexColor;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a hex color string formatted as #RRGGBB or #RRGGBBAA")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                HexColor::from_hex(value).map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_str(HexColorVisitor)
    }
}

/// Complete typed Ant Design token set for a single [`ThemeVariant`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesignTokens {
    pub colors: ColorTokens,
    pub typography: TypographyTokens,
    pub spacing: SpacingTokens,
    pub radii: RadiusTokens,
    pub sizing: SizingTokens,
    pub shadows: ShadowTokens,
}

impl DesignTokens {
    /// Loads and parses the compile-time embedded token asset for `variant`.
    pub fn embedded(variant: ThemeVariant) -> Result<Self, TokenError> {
        let raw = match variant {
            ThemeVariant::Light => EMBEDDED_LIGHT_JSON,
            ThemeVariant::Dark => EMBEDDED_DARK_JSON,
        };
        Self::from_json_str(raw)
    }

    /// Parses a JSON string into validated [`DesignTokens`].
    pub fn from_json_str(raw: &str) -> Result<Self, TokenError> {
        Ok(serde_json::from_str(raw)?)
    }
}

/// Semantic surface, text, border, and status color tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColorTokens {
    pub bg_base: HexColor,
    pub bg_container: HexColor,
    pub bg_elevated: HexColor,
    pub bg_layout: HexColor,
    pub bg_spotlight: HexColor,
    pub text_primary: HexColor,
    pub text_secondary: HexColor,
    pub text_tertiary: HexColor,
    pub text_disabled: HexColor,
    pub border_base: HexColor,
    pub border_secondary: HexColor,
    pub primary: HexColor,
    pub primary_hover: HexColor,
    pub primary_active: HexColor,
    pub primary_bg: HexColor,
    pub success: HexColor,
    pub success_bg: HexColor,
    pub warning: HexColor,
    pub warning_bg: HexColor,
    pub error: HexColor,
    pub error_bg: HexColor,
    pub info: HexColor,
    pub info_bg: HexColor,
}

/// Font family and typographic scale tokens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypographyTokens {
    pub font_family_sans: String,
    pub font_family_mono: String,
    pub size_xs: f32,
    pub size_sm: f32,
    pub size_base: f32,
    pub size_lg: f32,
    pub size_xl: f32,
    pub size_h1: f32,
    pub line_height: f32,
}

/// Spacing scale tokens in logical pixels.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpacingTokens {
    pub xxs: f32,
    pub xs: f32,
    pub sm: f32,
    pub md: f32,
    pub lg: f32,
    pub xl: f32,
    pub xxl: f32,
}

/// Corner radius tokens in logical pixels.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RadiusTokens {
    pub xs: f32,
    pub sm: f32,
    pub md: f32,
    pub lg: f32,
}

/// Component and layout sizing tokens in logical pixels.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SizingTokens {
    pub control_sm: f32,
    pub control_md: f32,
    pub control_lg: f32,
    pub sidebar_width: f32,
    pub topbar_height: f32,
    pub modal_width_sm: f32,
    pub modal_width_md: f32,
}

/// Border stroke and elevation tokens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowTokens {
    pub card_stroke_width: f32,
    pub focus_ring_width: f32,
    pub elevation_alpha: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_light_and_dark_tokens_parse_and_preserve_contrast() {
        let light = DesignTokens::embedded(ThemeVariant::Light).expect("light tokens should parse");
        let dark = DesignTokens::embedded(ThemeVariant::Dark).expect("dark tokens should parse");

        assert!(
            dark.colors.bg_base.relative_luminance() < light.colors.bg_base.relative_luminance(),
            "dark bg_base should be darker than light bg_base"
        );
        assert!(
            light.colors.text_primary.relative_luminance()
                < light.colors.bg_base.relative_luminance(),
            "light text_primary should be darker than light bg_base"
        );
        assert!(
            dark.colors.text_primary.relative_luminance()
                > dark.colors.bg_base.relative_luminance(),
            "dark text_primary should be lighter than dark bg_base"
        );
    }

    #[test]
    fn hex_color_parses_6_and_8_digits_and_rejects_invalid() {
        let primary = HexColor::from_hex("#1677ff").expect("6-digit hex should parse");
        assert_eq!(
            primary,
            HexColor {
                r: 0x16,
                g: 0x77,
                b: 0xff,
                a: 0xff,
            }
        );

        let dark_text = HexColor::from_hex("#ffffffd9").expect("8-digit hex should parse");
        assert_eq!(
            dark_text,
            HexColor {
                r: 0xff,
                g: 0xff,
                b: 0xff,
                a: 217,
            }
        );

        assert!(matches!(
            HexColor::from_hex("#xyz"),
            Err(TokenError::InvalidHexColor(_))
        ));
        assert!(matches!(
            HexColor::from_hex("1677ff"),
            Err(TokenError::InvalidHexColor(_))
        ));
        assert!(matches!(
            HexColor::from_hex("#12345"),
            Err(TokenError::InvalidHexColor(_))
        ));
        assert!(matches!(
            HexColor::from_hex("#+12233"),
            Err(TokenError::InvalidHexColor(_))
        ));
        assert!(matches!(
            HexColor::from_hex(" #1677ff "),
            Err(TokenError::InvalidHexColor(_))
        ));
    }

    #[test]
    fn from_json_str_rejects_incomplete_schema() {
        let incomplete = r##"{
            "colors": {
                "bg_base": "#ffffff"
            }
        }"##;
        let err = DesignTokens::from_json_str(incomplete)
            .expect_err("incomplete token JSON must return an error");
        assert!(matches!(err, TokenError::Json(_)));
    }

    #[test]
    fn hex_color_serde_round_trips_and_validates_inside_json() {
        let round_trip_6 = serde_json::to_string(&HexColor::from_rgba(0x16, 0x77, 0xff, 0xff))
            .expect("serialize 6-digit hex");
        assert_eq!(round_trip_6, "\"#1677ff\"");
        let parsed_6: HexColor =
            serde_json::from_str(&round_trip_6).expect("deserialize 6-digit hex");
        assert_eq!(parsed_6, HexColor::from_rgba(0x16, 0x77, 0xff, 0xff));

        let round_trip_8 = serde_json::to_string(&HexColor::from_rgba(0xff, 0xff, 0xff, 217))
            .expect("serialize 8-digit hex");
        assert_eq!(round_trip_8, "\"#ffffffd9\"");
        let parsed_8: HexColor =
            serde_json::from_str(&round_trip_8).expect("deserialize 8-digit hex");
        assert_eq!(parsed_8, HexColor::from_rgba(0xff, 0xff, 0xff, 217));

        let bad_hex_json: Result<HexColor, _> = serde_json::from_str("\"#nothex\"");
        assert!(bad_hex_json.is_err());
    }

    #[test]
    fn embedded_tokens_expose_expected_font_families_and_scale() {
        for variant in ThemeVariant::ALL {
            let tokens = DesignTokens::embedded(variant).expect("embedded tokens should parse");
            assert_eq!(tokens.typography.font_family_sans, "Noto Sans");
            assert_eq!(tokens.typography.font_family_mono, "Noto Sans Mono");
            assert!(tokens.typography.size_xs < tokens.typography.size_base);
            assert!(tokens.typography.size_base < tokens.typography.size_h1);
            assert!(tokens.sizing.sidebar_width > 0.0);
            assert!(tokens.shadows.elevation_alpha > 0);
        }
    }
}
