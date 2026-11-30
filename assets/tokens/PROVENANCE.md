# Ant Design Token Provenance

## Extraction Commands

Tokens were extracted live from `https://ant.design/` using `dembrandt` v0.43.0 (schema v1.23.0) with headless Chromium:

```bash
npx --yes dembrandt https://ant.design --json-only > /tmp/ant-light-raw.json
npx --yes dembrandt https://ant.design --dark-mode --json-only > /tmp/ant-dark-raw.json
```

(Note: `dembrandt` v0.43.0 uses `--json-only` for machine-readable JSON output rather than `--json`.)

## Observed Live Extraction Results

### Light Mode (`colorScheme: "light"`, HTTP 200)
- `colors.semantic.primary`: `rgb(22, 119, 255)` -> `#1677ff`
- `colors.semantic.background`: `rgb(255, 255, 255)` -> `#ffffff`
- `colors.semantic.text`: `rgba(0, 0, 0, 0.88)` -> `#000000e0`
- `colors.semantic.accent`: `rgb(255, 77, 79)` -> `#ff4d4f`
- `borders.combinations`: `1px solid rgb(217, 217, 217)` -> `#d9d9d9` (`border_base`), `1px solid rgb(240, 240, 240)` -> `#f0f0f0` (`border_secondary`)
- `typography.styles`: `heading-1` `38px` (`lineHeight: 1.21`), body/UI base `14px` (`fontSize: "14px"` on buttons, `lineHeight: "1.57"`)
- `spacing.scaleType`: `4px` scale (`4`, `8`, `12`, `16`, `20`, `24`, `32`)
- `borderRadius.values`: `2px`, `4px`, `6px`, `8px`
- `components.buttons` box heights: `24` (sm), `32` (md), `40` (lg)

### Dark Mode (`--dark-mode`, HTTP 200)
- `colors.semantic.primary`: `rgb(22, 104, 220)` -> `#1668dc`
- `colors.semantic.background`: `rgb(20, 20, 20)` -> `#141414`
- `colors.semantic.text`: `rgba(255, 255, 255, 0.85)` -> `#ffffffd9`
- `colors.semantic.accent`: `rgb(220, 68, 70)` -> `#dc4446`
- `colors.palette`: `rgb(66, 66, 66)` -> `#424242` (`border_base`, `bg_spotlight`)

## Normalization into `DesignTokens` Schema

Where semantic state variants (such as `success`, `warning`, `primary_hover`, `primary_active`, `*_bg`, `text_secondary/tertiary/disabled`, and dark `bg_elevated`/`bg_layout`/`border_secondary`) were not directly surfaced by the homepage DOM snapshot, canonical Ant Design v5 `defaultAlgorithm` (Light) and `darkAlgorithm` (Dark) seed/map tokens were populated so both themes preserve full semantic parity and WCAG contrast.

Typography families are mapped to the bundled open-licensed fonts in `assets/fonts/`:
- `font_family_sans`: `"Noto Sans"` (`NotoSans-Regular.ttf`, `NotoSans-Medium.ttf`, `NotoSans-SemiBold.ttf`)
- `font_family_mono`: `"Noto Sans Mono"` (`NotoSansMono-Regular.ttf`)
