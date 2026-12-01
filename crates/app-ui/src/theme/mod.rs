//! Centralized Ant Design theme engine for `connmgr`.
//!
//! This module is the **sole** owner of `egui::Color32`, `egui::Visuals`, `egui::Style`,
//! `egui::Stroke`, `egui::CornerRadius`, `egui::Margin`, `egui::Shadow`, and `egui::FontId`
//! construction derived from [`DesignTokens`].

use std::collections::BTreeMap;
use std::sync::Arc;

use design_tokens::{DesignTokens, HexColor, ThemeVariant};
use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Painter, Pos2,
    Rect, RichText, Shadow, Shape, Stroke, Style, TextStyle, Theme, ThemePreference, Vec2, Visuals,
    epaint::text::FontTweak,
};

use crate::settings::ThemeMode;

const NOTO_SANS_REGULAR: &[u8] = include_bytes!("../../../../assets/fonts/NotoSans-Regular.ttf");
const NOTO_SANS_MEDIUM: &[u8] = include_bytes!("../../../../assets/fonts/NotoSans-Medium.ttf");
const NOTO_SANS_SEMIBOLD: &[u8] = include_bytes!("../../../../assets/fonts/NotoSans-SemiBold.ttf");
const NOTO_SANS_MONO_REGULAR: &[u8] =
    include_bytes!("../../../../assets/fonts/NotoSansMono-Regular.ttf");

const FONT_REGULAR_KEY: &str = "noto_sans_regular";
const FONT_MEDIUM_KEY: &str = "noto_sans_medium";
const FONT_SEMIBOLD_KEY: &str = "noto_sans_semibold";
const FONT_MONO_KEY: &str = "noto_sans_mono_regular";

/// Custom [`FontFamily`] name mapped to `NotoSans-Medium.ttf`.
pub const FONT_FAMILY_MEDIUM: &str = "noto-sans-medium";
/// Custom [`FontFamily`] name mapped to `NotoSans-SemiBold.ttf`.
pub const FONT_FAMILY_SEMIBOLD: &str = "noto-sans-semibold";

/// Resolved Ant Design theme binding [`DesignTokens`] and [`ThemeVariant`].
#[derive(Debug, Clone)]
pub struct AntTheme {
    pub tokens: DesignTokens,
    pub variant: ThemeVariant,
}

impl AntTheme {
    /// Resolves a [`ThemeMode`] (including [`ThemeMode::System`] via OS detection) to [`ThemeVariant`].
    pub fn resolve_variant(mode: ThemeMode) -> ThemeVariant {
        match mode {
            ThemeMode::Light => ThemeVariant::Light,
            ThemeMode::Dark => ThemeVariant::Dark,
            ThemeMode::System => match dark_light::detect() {
                Ok(dark_light::Mode::Dark) => ThemeVariant::Dark,
                _ => ThemeVariant::Light,
            },
        }
    }

    /// Loads the embedded [`DesignTokens`] for `variant`.
    pub fn from_variant(variant: ThemeVariant) -> Self {
        let tokens =
            DesignTokens::embedded(variant).expect("embedded Ant Design tokens must be valid");
        Self { tokens, variant }
    }

    /// Resolves `mode` and loads the corresponding [`AntTheme`].
    pub fn from_mode(mode: ThemeMode) -> Self {
        Self::from_variant(Self::resolve_variant(mode))
    }

    /// Installs the bundled Noto Sans and Noto Sans Mono fonts into `ctx`.
    pub fn install_fonts(ctx: &egui::Context) {
        let mut fonts = FontDefinitions::default();

        fonts.font_data.insert(
            FONT_REGULAR_KEY.to_owned(),
            Arc::new(FontData::from_static(NOTO_SANS_REGULAR)),
        );
        fonts.font_data.insert(
            FONT_MEDIUM_KEY.to_owned(),
            Arc::new(FontData::from_static(NOTO_SANS_MEDIUM).tweak(FontTweak::default())),
        );
        fonts.font_data.insert(
            FONT_SEMIBOLD_KEY.to_owned(),
            Arc::new(FontData::from_static(NOTO_SANS_SEMIBOLD).tweak(FontTweak::default())),
        );
        fonts.font_data.insert(
            FONT_MONO_KEY.to_owned(),
            Arc::new(FontData::from_static(NOTO_SANS_MONO_REGULAR)),
        );

        let existing_proportional = fonts
            .families
            .get(&FontFamily::Proportional)
            .cloned()
            .unwrap_or_default();
        let mut proportional = vec![FONT_REGULAR_KEY.to_owned()];
        for name in &existing_proportional {
            if !proportional.contains(name) {
                proportional.push(name.clone());
            }
        }
        fonts
            .families
            .insert(FontFamily::Proportional, proportional.clone());

        let mut medium_chain = vec![FONT_MEDIUM_KEY.to_owned(), FONT_REGULAR_KEY.to_owned()];
        for name in &existing_proportional {
            if !medium_chain.contains(name) {
                medium_chain.push(name.clone());
            }
        }
        fonts.families.insert(
            FontFamily::Name(Arc::from(FONT_FAMILY_MEDIUM)),
            medium_chain,
        );

        let mut semibold_chain = vec![FONT_SEMIBOLD_KEY.to_owned(), FONT_REGULAR_KEY.to_owned()];
        for name in &existing_proportional {
            if !semibold_chain.contains(name) {
                semibold_chain.push(name.clone());
            }
        }
        fonts.families.insert(
            FontFamily::Name(Arc::from(FONT_FAMILY_SEMIBOLD)),
            semibold_chain,
        );

        let existing_mono = fonts
            .families
            .get(&FontFamily::Monospace)
            .cloned()
            .unwrap_or_default();
        let mut monospace = vec![FONT_MONO_KEY.to_owned()];
        for name in &existing_mono {
            if !monospace.contains(name) {
                monospace.push(name.clone());
            }
        }
        fonts.families.insert(FontFamily::Monospace, monospace);

        ctx.set_fonts(fonts);
    }

    /// Applies the resolved Ant Design theme to `ctx` and returns the active [`AntTheme`].
    pub fn apply(ctx: &egui::Context, mode: ThemeMode) -> Self {
        let theme = Self::from_mode(mode);
        let style = theme.to_style();

        let (preference, egui_theme) = match theme.variant {
            ThemeVariant::Light => (ThemePreference::Light, Theme::Light),
            ThemeVariant::Dark => (ThemePreference::Dark, Theme::Dark),
        };
        ctx.set_theme(preference);
        ctx.set_style_of(egui_theme, style.clone());
        ctx.set_global_style(style);
        theme
    }

    /// Converts [`DesignTokens`] into an [`egui::Visuals`] configuration.
    pub fn to_visuals(&self) -> Visuals {
        let mut visuals = match self.variant {
            ThemeVariant::Light => Visuals::light(),
            ThemeVariant::Dark => Visuals::dark(),
        };

        let is_dark = self.variant == ThemeVariant::Dark;
        let radius_md = self.radius_md();
        let radius_sm = self.radius_sm();
        let stroke_w = self.tokens.shadows.card_stroke_width;
        let focus_w = self.tokens.shadows.focus_ring_width;

        visuals.dark_mode = is_dark;
        visuals.override_text_color = None;
        visuals.weak_text_alpha = 0.65;
        visuals.weak_text_color = Some(self.text_secondary());
        visuals.hyperlink_color = self.primary();
        visuals.faint_bg_color = self.bg_layout();
        visuals.extreme_bg_color = self.bg_container();
        visuals.text_edit_bg_color = Some(self.bg_container());
        visuals.code_bg_color = self.bg_layout();
        visuals.warn_fg_color = self.warning();
        visuals.error_fg_color = self.error();

        visuals.window_corner_radius = self.radius_lg();
        visuals.window_shadow = self.shadow_elevated();
        visuals.window_fill = self.bg_elevated();
        visuals.window_stroke = Stroke::new(stroke_w, self.border_base());
        visuals.window_highlight_topmost = true;

        visuals.menu_corner_radius = radius_md;
        visuals.panel_fill = self.bg_base();
        visuals.popup_shadow = self.shadow_elevated();
        visuals.resize_corner_size = self.space_sm();

        visuals.text_cursor.stroke = Stroke::new(focus_w, self.primary());

        visuals.selection.bg_fill = self.primary_bg();
        visuals.selection.stroke = Stroke::new(stroke_w, self.primary());

        visuals.ime_composition.active_underline_stroke = Stroke::new(focus_w, self.primary());
        visuals.ime_composition.inactive_underline_stroke =
            Stroke::new(focus_w, self.border_base());

        visuals.widgets.noninteractive.bg_fill = self.bg_container();
        visuals.widgets.noninteractive.weak_bg_fill = self.bg_layout();
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(stroke_w, self.border_secondary());
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(stroke_w, self.text_primary());
        visuals.widgets.noninteractive.corner_radius = radius_sm;
        visuals.widgets.noninteractive.expansion = 0.0;

        visuals.widgets.inactive.bg_fill = self.bg_container();
        visuals.widgets.inactive.weak_bg_fill = self.bg_container();
        visuals.widgets.inactive.bg_stroke = Stroke::new(stroke_w, self.border_base());
        visuals.widgets.inactive.fg_stroke = Stroke::new(stroke_w, self.text_primary());
        visuals.widgets.inactive.corner_radius = radius_md;
        visuals.widgets.inactive.expansion = 0.0;

        visuals.widgets.hovered.bg_fill = self.bg_container();
        visuals.widgets.hovered.weak_bg_fill = self.bg_layout();
        visuals.widgets.hovered.bg_stroke = Stroke::new(stroke_w, self.primary_hover());
        visuals.widgets.hovered.fg_stroke = Stroke::new(stroke_w, self.primary_hover());
        visuals.widgets.hovered.corner_radius = radius_md;
        visuals.widgets.hovered.expansion = 0.0;

        visuals.widgets.active.bg_fill = self.primary_bg();
        visuals.widgets.active.weak_bg_fill = self.primary_bg();
        visuals.widgets.active.bg_stroke = Stroke::new(stroke_w, self.primary_active());
        visuals.widgets.active.fg_stroke = Stroke::new(stroke_w, self.primary_active());
        visuals.widgets.active.corner_radius = radius_md;
        visuals.widgets.active.expansion = 0.0;

        visuals.widgets.open.bg_fill = self.bg_elevated();
        visuals.widgets.open.weak_bg_fill = self.primary_bg();
        visuals.widgets.open.bg_stroke = Stroke::new(stroke_w, self.primary());
        visuals.widgets.open.fg_stroke = Stroke::new(stroke_w, self.text_primary());
        visuals.widgets.open.corner_radius = radius_md;
        visuals.widgets.open.expansion = 0.0;

        visuals.button_frame = true;
        visuals.collapsing_header_frame = false;
        visuals.indent_has_left_vline = false;
        visuals.striped = false;
        visuals.interact_cursor = Some(egui::CursorIcon::PointingHand);
        visuals.disabled_alpha = 0.45;

        visuals
    }

    /// Converts [`DesignTokens`] into a complete [`egui::Style`].
    pub fn to_style(&self) -> Style {
        let mut style = Style::default();
        let text_styles: BTreeMap<TextStyle, FontId> = [
            (TextStyle::Small, self.font_xs()),
            (TextStyle::Body, self.font_base()),
            (TextStyle::Button, self.font_base_medium()),
            (TextStyle::Heading, self.font_xl_semibold()),
            (TextStyle::Monospace, self.font_mono_base()),
        ]
        .into();
        style.text_styles = text_styles;

        style.spacing.item_spacing = Vec2::new(self.space_xs(), self.space_xs());
        style.spacing.window_margin = self.margin_md();
        style.spacing.menu_margin = self.margin_xs();
        style.spacing.button_padding = Vec2::new(self.space_md(), self.space_xxs());
        style.spacing.indent = self.space_lg();
        style.spacing.interact_size = Vec2::new(self.control_lg(), self.control_md());
        style.spacing.combo_width = self.select_min_width();
        style.spacing.text_edit_width = self.sidebar_width();
        style.spacing.extra_text_line_spacing = self.space_xxs();
        style.spacing.icon_spacing = self.space_xs();
        style.spacing.menu_spacing = self.space_xxs();

        style.visuals = self.to_visuals();
        style.animation_time = 0.12;
        style
    }

    // --- Color Accessors ---

    fn hex_to_color32(c: HexColor) -> Color32 {
        Color32::from_rgba_unmultiplied(c.r, c.g, c.b, c.a)
    }

    pub fn bg_base(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.bg_base)
    }

    pub fn bg_container(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.bg_container)
    }

    pub fn bg_elevated(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.bg_elevated)
    }

    pub fn bg_layout(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.bg_layout)
    }

    pub fn bg_spotlight(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.bg_spotlight)
    }

    pub fn text_primary(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.text_primary)
    }

    pub fn text_secondary(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.text_secondary)
    }

    pub fn text_tertiary(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.text_tertiary)
    }

    pub fn text_disabled(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.text_disabled)
    }

    /// High-contrast foreground color for solid Primary and Danger button fills.
    pub const fn text_on_primary(&self) -> Color32 {
        Color32::WHITE
    }

    pub fn border_base(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.border_base)
    }

    pub fn border_secondary(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.border_secondary)
    }

    pub fn primary(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.primary)
    }

    pub fn primary_hover(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.primary_hover)
    }

    pub fn primary_active(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.primary_active)
    }

    pub fn primary_bg(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.primary_bg)
    }

    pub fn success(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.success)
    }

    pub fn success_bg(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.success_bg)
    }

    pub fn warning(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.warning)
    }

    pub fn warning_bg(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.warning_bg)
    }

    pub fn error(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.error)
    }

    pub fn error_bg(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.error_bg)
    }

    pub fn info(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.info)
    }

    pub fn info_bg(&self) -> Color32 {
        Self::hex_to_color32(self.tokens.colors.info_bg)
    }

    /// Hover shade for destructive/error interactive controls.
    pub fn error_hover(&self) -> Color32 {
        self.error().gamma_multiply(0.88)
    }

    /// Active/pressed shade for destructive/error interactive controls.
    pub fn error_active(&self) -> Color32 {
        self.error().gamma_multiply(0.75)
    }

    /// Semi-transparent backdrop scrim for modal overlays.
    pub const fn backdrop_scrim(&self) -> Color32 {
        let alpha = match self.variant {
            ThemeVariant::Light => 115,
            ThemeVariant::Dark => 165,
        };
        Color32::from_black_alpha(alpha)
    }

    /// Transparent color for borderless/ghost surfaces.
    pub const fn transparent(&self) -> Color32 {
        Color32::TRANSPARENT
    }

    /// Focus ring color derived from the primary token.
    pub fn focus_ring_color(&self) -> Color32 {
        self.primary().gamma_multiply(0.35)
    }

    /// Muted fill color for buttons in loading state.
    pub fn loading_fill(&self, base: Color32) -> Color32 {
        base.gamma_multiply(0.75)
    }

    /// Disables egui's multiplicative `disabled_alpha` inside a local scope when
    /// a widget already applies explicit Ant Design disabled token colors.
    pub fn use_explicit_disabled_tokens(&self, style: &mut Style) {
        style.visuals.disabled_alpha = 1.0;
    }

    /// Paints a dashed rounded-rectangle border using theme dash/gap lengths.
    pub fn paint_dashed_rect(
        &self,
        painter: &Painter,
        rect: Rect,
        radius: CornerRadius,
        stroke: Stroke,
    ) {
        let inset_rect = rect.shrink(stroke.width * 0.5);
        if inset_rect.width() <= 0.0 || inset_rect.height() <= 0.0 {
            return;
        }
        let max_r = (inset_rect.width() * 0.5).min(inset_rect.height() * 0.5);
        let r_nw = f32::from(radius.nw).min(max_r);
        let r_ne = f32::from(radius.ne).min(max_r);
        let r_se = f32::from(radius.se).min(max_r);
        let r_sw = f32::from(radius.sw).min(max_r);

        let mut points = Vec::with_capacity(21);
        let push_arc = |pts: &mut Vec<Pos2>, center: Pos2, r: f32, start_deg: f32, end_deg: f32| {
            if r <= 0.0 {
                pts.push(center);
                return;
            }
            const STEPS: usize = 4;
            for i in 0..=STEPS {
                let t = i as f32 / STEPS as f32;
                let angle = (start_deg + (end_deg - start_deg) * t).to_radians();
                pts.push(Pos2::new(
                    center.x + r * angle.cos(),
                    center.y + r * angle.sin(),
                ));
            }
        };

        // Clockwise from top-left corner
        push_arc(
            &mut points,
            Pos2::new(inset_rect.left() + r_nw, inset_rect.top() + r_nw),
            r_nw,
            180.0,
            270.0,
        );
        push_arc(
            &mut points,
            Pos2::new(inset_rect.right() - r_ne, inset_rect.top() + r_ne),
            r_ne,
            270.0,
            360.0,
        );
        push_arc(
            &mut points,
            Pos2::new(inset_rect.right() - r_se, inset_rect.bottom() - r_se),
            r_se,
            0.0,
            90.0,
        );
        push_arc(
            &mut points,
            Pos2::new(inset_rect.left() + r_sw, inset_rect.bottom() - r_sw),
            r_sw,
            90.0,
            180.0,
        );
        if let Some(&first) = points.first() {
            points.push(first);
        }

        let dash = self.space_xxs();
        let gap = self.space_xxs();
        painter.extend(Shape::dashed_line(&points, stroke, dash, gap));
    }

    // --- Typography Accessors ---

    pub fn font_xs(&self) -> FontId {
        FontId::new(self.tokens.typography.size_xs, FontFamily::Proportional)
    }

    pub fn font_sm(&self) -> FontId {
        FontId::new(self.tokens.typography.size_sm, FontFamily::Proportional)
    }

    pub fn font_base(&self) -> FontId {
        FontId::new(self.tokens.typography.size_base, FontFamily::Proportional)
    }

    pub fn font_lg(&self) -> FontId {
        FontId::new(self.tokens.typography.size_lg, FontFamily::Proportional)
    }

    pub fn font_xl(&self) -> FontId {
        FontId::new(self.tokens.typography.size_xl, FontFamily::Proportional)
    }

    pub fn font_h1(&self) -> FontId {
        FontId::new(self.tokens.typography.size_h1, FontFamily::Proportional)
    }

    pub fn font_sm_medium(&self) -> FontId {
        FontId::new(
            self.tokens.typography.size_sm,
            FontFamily::Name(Arc::from(FONT_FAMILY_MEDIUM)),
        )
    }

    pub fn font_base_medium(&self) -> FontId {
        FontId::new(
            self.tokens.typography.size_base,
            FontFamily::Name(Arc::from(FONT_FAMILY_MEDIUM)),
        )
    }

    pub fn font_lg_semibold(&self) -> FontId {
        FontId::new(
            self.tokens.typography.size_lg,
            FontFamily::Name(Arc::from(FONT_FAMILY_SEMIBOLD)),
        )
    }

    pub fn font_xl_semibold(&self) -> FontId {
        FontId::new(
            self.tokens.typography.size_xl,
            FontFamily::Name(Arc::from(FONT_FAMILY_SEMIBOLD)),
        )
    }

    pub fn font_h1_semibold(&self) -> FontId {
        FontId::new(
            self.tokens.typography.size_h1,
            FontFamily::Name(Arc::from(FONT_FAMILY_SEMIBOLD)),
        )
    }

    pub fn font_mono_xs(&self) -> FontId {
        FontId::new(self.tokens.typography.size_xs, FontFamily::Monospace)
    }

    pub fn font_mono_sm(&self) -> FontId {
        FontId::new(self.tokens.typography.size_sm, FontFamily::Monospace)
    }

    pub fn font_mono_base(&self) -> FontId {
        FontId::new(self.tokens.typography.size_base, FontFamily::Monospace)
    }

    pub fn rich_text(&self, text: impl Into<String>) -> RichText {
        RichText::new(text)
            .font(self.font_base())
            .color(self.text_primary())
    }

    pub fn rich_secondary(&self, text: impl Into<String>) -> RichText {
        RichText::new(text)
            .font(self.font_sm())
            .color(self.text_secondary())
    }

    pub fn rich_mono(&self, text: impl Into<String>) -> RichText {
        RichText::new(text)
            .font(self.font_mono_base())
            .color(self.text_primary())
    }

    pub fn rich_heading(&self, text: impl Into<String>) -> RichText {
        RichText::new(text)
            .font(self.font_xl_semibold())
            .color(self.text_primary())
    }

    pub fn rich_title(&self, text: impl Into<String>) -> RichText {
        RichText::new(text)
            .font(self.font_lg_semibold())
            .color(self.text_primary())
    }

    // --- Spacing & Margin Accessors ---

    pub const fn space_xxs(&self) -> f32 {
        self.tokens.spacing.xxs
    }

    pub const fn space_xs(&self) -> f32 {
        self.tokens.spacing.xs
    }

    pub const fn space_sm(&self) -> f32 {
        self.tokens.spacing.sm
    }

    pub const fn space_md(&self) -> f32 {
        self.tokens.spacing.md
    }

    pub const fn space_lg(&self) -> f32 {
        self.tokens.spacing.lg
    }

    pub const fn space_xl(&self) -> f32 {
        self.tokens.spacing.xl
    }

    pub const fn space_xxl(&self) -> f32 {
        self.tokens.spacing.xxl
    }

    const fn f32_to_i8(v: f32) -> i8 {
        v.round().clamp(0.0, i8::MAX as f32) as i8
    }

    const fn f32_to_u8(v: f32) -> u8 {
        v.round().clamp(0.0, u8::MAX as f32) as u8
    }

    pub const fn margin_none(&self) -> Margin {
        Margin::ZERO
    }

    pub const fn margin_xxs(&self) -> Margin {
        Margin::same(Self::f32_to_i8(self.tokens.spacing.xxs))
    }

    pub const fn margin_xs(&self) -> Margin {
        Margin::same(Self::f32_to_i8(self.tokens.spacing.xs))
    }

    pub const fn margin_sm(&self) -> Margin {
        Margin::same(Self::f32_to_i8(self.tokens.spacing.sm))
    }

    pub const fn margin_md(&self) -> Margin {
        Margin::same(Self::f32_to_i8(self.tokens.spacing.md))
    }

    pub const fn margin_lg(&self) -> Margin {
        Margin::same(Self::f32_to_i8(self.tokens.spacing.lg))
    }

    pub const fn margin_xl(&self) -> Margin {
        Margin::same(Self::f32_to_i8(self.tokens.spacing.xl))
    }

    pub const fn margin_symmetric_sm(&self) -> Margin {
        Margin::symmetric(
            Self::f32_to_i8(self.tokens.spacing.xs),
            Self::f32_to_i8(self.tokens.spacing.xxs),
        )
    }

    pub const fn margin_symmetric_md(&self) -> Margin {
        Margin::symmetric(
            Self::f32_to_i8(self.tokens.spacing.sm),
            Self::f32_to_i8(self.tokens.spacing.xs),
        )
    }

    pub const fn margin_symmetric_lg(&self) -> Margin {
        Margin::symmetric(
            Self::f32_to_i8(self.tokens.spacing.lg),
            Self::f32_to_i8(self.tokens.spacing.md),
        )
    }

    pub const fn item_spacing_xs(&self) -> Vec2 {
        Vec2::new(self.tokens.spacing.xxs, self.tokens.spacing.xxs)
    }

    pub const fn item_spacing_sm(&self) -> Vec2 {
        Vec2::new(self.tokens.spacing.xs, self.tokens.spacing.xs)
    }

    pub const fn item_spacing_md(&self) -> Vec2 {
        Vec2::new(self.tokens.spacing.md, self.tokens.spacing.sm)
    }

    // --- Radius Accessors ---

    pub const fn radius_xs(&self) -> CornerRadius {
        CornerRadius::same(Self::f32_to_u8(self.tokens.radii.xs))
    }

    pub const fn radius_sm(&self) -> CornerRadius {
        CornerRadius::same(Self::f32_to_u8(self.tokens.radii.sm))
    }

    pub const fn radius_md(&self) -> CornerRadius {
        CornerRadius::same(Self::f32_to_u8(self.tokens.radii.md))
    }

    pub const fn radius_lg(&self) -> CornerRadius {
        CornerRadius::same(Self::f32_to_u8(self.tokens.radii.lg))
    }

    pub const fn radius_pill(&self) -> CornerRadius {
        CornerRadius::same(u8::MAX)
    }

    // --- Stroke & Shadow Accessors ---

    pub const fn stroke_none(&self) -> Stroke {
        Stroke::NONE
    }

    pub fn stroke_with_color(&self, color: Color32) -> Stroke {
        Stroke::new(self.tokens.shadows.card_stroke_width, color)
    }

    pub fn stroke_base(&self) -> Stroke {
        Stroke::new(self.tokens.shadows.card_stroke_width, self.border_base())
    }

    pub fn stroke_secondary(&self) -> Stroke {
        Stroke::new(
            self.tokens.shadows.card_stroke_width,
            self.border_secondary(),
        )
    }

    pub fn stroke_primary(&self) -> Stroke {
        Stroke::new(self.tokens.shadows.card_stroke_width, self.primary())
    }

    pub fn stroke_primary_hover(&self) -> Stroke {
        Stroke::new(self.tokens.shadows.card_stroke_width, self.primary_hover())
    }

    pub fn stroke_focus(&self) -> Stroke {
        Stroke::new(self.tokens.shadows.focus_ring_width, self.primary())
    }

    pub fn stroke_error(&self) -> Stroke {
        Stroke::new(self.tokens.shadows.card_stroke_width, self.error())
    }

    pub fn stroke_success(&self) -> Stroke {
        Stroke::new(self.tokens.shadows.card_stroke_width, self.success())
    }

    pub fn stroke_warning(&self) -> Stroke {
        Stroke::new(self.tokens.shadows.card_stroke_width, self.warning())
    }

    pub fn stroke_info(&self) -> Stroke {
        Stroke::new(self.tokens.shadows.card_stroke_width, self.info())
    }

    pub fn stroke_tab_indicator(&self) -> Stroke {
        Stroke::new(self.tokens.shadows.focus_ring_width, self.primary())
    }

    pub const fn shadow_none(&self) -> Shadow {
        Shadow::NONE
    }

    pub const fn shadow_card(&self) -> Shadow {
        Shadow {
            offset: [0, 2],
            blur: 8,
            spread: 0,
            color: Color32::from_black_alpha(self.tokens.shadows.elevation_alpha),
        }
    }

    pub const fn shadow_elevated(&self) -> Shadow {
        let alpha = self.tokens.shadows.elevation_alpha.saturating_mul(2);
        Shadow {
            offset: [0, 6],
            blur: 16,
            spread: 0,
            color: Color32::from_black_alpha(alpha),
        }
    }

    // --- Sizing Accessors ---

    pub const fn control_sm(&self) -> f32 {
        self.tokens.sizing.control_sm
    }

    pub const fn control_md(&self) -> f32 {
        self.tokens.sizing.control_md
    }

    pub const fn control_lg(&self) -> f32 {
        self.tokens.sizing.control_lg
    }

    pub const fn sidebar_width(&self) -> f32 {
        self.tokens.sizing.sidebar_width
    }

    pub const fn topbar_height(&self) -> f32 {
        self.tokens.sizing.topbar_height
    }

    pub const fn modal_width_sm(&self) -> f32 {
        self.tokens.sizing.modal_width_sm
    }

    pub const fn modal_width_md(&self) -> f32 {
        self.tokens.sizing.modal_width_md
    }

    pub fn button_min_size(&self, height: f32) -> Vec2 {
        Vec2::new(height + self.space_lg(), height)
    }

    pub fn select_min_width(&self) -> f32 {
        self.tokens.sizing.sidebar_width * 0.75
    }

    pub fn switch_track_size(&self) -> Vec2 {
        Vec2::new(
            self.tokens.sizing.control_lg + self.tokens.spacing.xxs,
            self.tokens.sizing.control_sm,
        )
    }

    pub fn badge_dot_radius(&self) -> f32 {
        self.tokens.spacing.xxs
    }

    pub fn badge_min_size(&self) -> Vec2 {
        Vec2::new(
            self.tokens.spacing.lg,
            self.tokens.spacing.md + self.tokens.spacing.xxs,
        )
    }

    pub fn empty_icon_size(&self) -> f32 {
        self.tokens.sizing.topbar_height
    }

    pub fn empty_max_width(&self) -> f32 {
        self.tokens.sizing.modal_width_sm
    }

    pub fn tab_indicator_height(&self) -> f32 {
        self.tokens.shadows.focus_ring_width
    }

    pub fn divider_thickness(&self) -> f32 {
        self.tokens.shadows.card_stroke_width
    }

    pub fn focus_ring_offset(&self) -> f32 {
        self.tokens.shadows.focus_ring_width
    }

    pub fn card_header_min_height(&self) -> f32 {
        self.tokens.sizing.control_md
    }

    pub fn login_card_width(&self) -> f32 {
        self.tokens.sizing.modal_width_sm
    }

    pub fn center_card_top_space(&self) -> f32 {
        self.tokens.spacing.xxl
    }

    pub fn scroll_list_max_height(&self) -> f32 {
        self.tokens.sizing.modal_width_md
    }

    pub fn rich_medium(&self, text: impl Into<String>) -> RichText {
        RichText::new(text)
            .font(self.font_base_medium())
            .color(self.text_primary())
    }

    pub fn rich_primary(&self, text: impl Into<String>) -> RichText {
        RichText::new(text)
            .font(self.font_base_medium())
            .color(self.primary())
    }

    pub fn rich_error(&self, text: impl Into<String>) -> RichText {
        RichText::new(text).font(self.font_sm()).color(self.error())
    }

    pub fn rich_warning(&self, text: impl Into<String>) -> RichText {
        RichText::new(text)
            .font(self.font_sm())
            .color(self.warning())
    }

    pub fn rich_success(&self, text: impl Into<String>) -> RichText {
        RichText::new(text)
            .font(self.font_sm())
            .color(self.success())
    }

    pub fn rich_mono_sm(&self, text: impl Into<String>) -> RichText {
        RichText::new(text)
            .font(self.font_mono_sm())
            .color(self.text_secondary())
    }

    pub fn full_panel_frame(&self) -> egui::Frame {
        egui::Frame::new()
            .fill(self.bg_base())
            .inner_margin(self.margin_none())
    }

    pub fn detail_scroll_frame(&self) -> egui::Frame {
        egui::Frame::new()
            .fill(self.bg_base())
            .inner_margin(self.margin_lg())
    }

    pub fn topbar_frame(&self) -> egui::Frame {
        egui::Frame::new()
            .fill(self.bg_container())
            .stroke(self.stroke_secondary())
            .inner_margin(self.margin_symmetric_lg())
    }

    pub fn sidebar_frame(&self) -> egui::Frame {
        egui::Frame::new()
            .fill(self.bg_container())
            .stroke(self.stroke_secondary())
            .inner_margin(self.margin_sm())
    }

    pub fn sidebar_item_frame(&self, selected: bool) -> egui::Frame {
        let (fill, stroke) = if selected {
            (self.primary_bg(), self.stroke_primary())
        } else {
            (self.transparent(), self.stroke_none())
        };
        egui::Frame::new()
            .fill(fill)
            .stroke(stroke)
            .corner_radius(self.radius_md())
            .inner_margin(self.margin_symmetric_md())
    }

    pub fn code_block_frame(&self) -> egui::Frame {
        egui::Frame::new()
            .fill(self.bg_layout())
            .stroke(self.stroke_secondary())
            .corner_radius(self.radius_md())
            .inner_margin(self.margin_md())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ant_theme_maps_light_and_dark_tokens_without_panic() {
        let light = AntTheme::from_mode(ThemeMode::Light);
        assert_eq!(light.variant, ThemeVariant::Light);
        let light_visuals = light.to_visuals();
        assert!(!light_visuals.dark_mode);
        let light_style = light.to_style();
        assert!(!light_style.visuals.dark_mode);
        assert_eq!(light_style.visuals.panel_fill, light.bg_base());
        assert_eq!(light_style.visuals.hyperlink_color, light.primary());

        let dark = AntTheme::from_mode(ThemeMode::Dark);
        assert_eq!(dark.variant, ThemeVariant::Dark);
        let dark_visuals = dark.to_visuals();
        assert!(dark_visuals.dark_mode);
        let dark_style = dark.to_style();
        assert!(dark_style.visuals.dark_mode);
        assert_eq!(dark_style.visuals.panel_fill, dark.bg_base());
        assert_ne!(light.bg_base(), dark.bg_base());

        let ctx = egui::Context::default();
        AntTheme::install_fonts(&ctx);
        let applied = AntTheme::apply(&ctx, ThemeMode::Dark);
        assert_eq!(applied.variant, ThemeVariant::Dark);
        assert!(ctx.global_style().visuals.dark_mode);

        let applied_light = AntTheme::apply(&ctx, ThemeMode::Light);
        assert_eq!(applied_light.variant, ThemeVariant::Light);
        assert!(!ctx.global_style().visuals.dark_mode);
    }
}
