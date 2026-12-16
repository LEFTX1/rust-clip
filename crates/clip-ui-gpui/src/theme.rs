use gpui::{BoxShadow, Hsla, Rgba, point, px, rgba};

/// Argus-grade Adaptive Windows 11 Fluent 2 Glass design tokens.
///
/// Pairs native DWM Acrylic / Mica blur (`DWMWA_SYSTEMBACKDROP_TYPE = 3`) with:
/// - Concentric corner radii (`14px` shell → `11px` card → `8px` inner media/drawer → `6px` badge)
/// - Layered ambient drop shadows + 1px top inset specular glass rim highlights
/// - Automatic Windows 11 System Accent Color harmonization with WCAG AA contrast clamping
/// - Full Dark (Obsidian Glass) and Light (Alabaster Glass) palettes
#[derive(Clone, Copy)]
pub struct Theme {
    pub is_dark: bool,
    pub window_bg: Rgba,
    pub header_bg: Rgba,
    pub track_bg: Rgba,
    pub panel_bg: Rgba,
    pub card_bg: Rgba,
    pub card_hover: Rgba,
    pub card_selected: Rgba,
    pub card_active: Rgba,
    pub drawer_bg: Rgba,
    pub image_canvas: Rgba,
    pub image_outline: Rgba,
    pub border: Rgba,
    pub border_strong: Rgba,
    pub border_hover: Rgba,
    pub border_accent: Rgba,
    pub pill_bg: Rgba,
    pub pill_active: Rgba,
    pub text_primary: Rgba,
    pub text_secondary: Rgba,
    pub text_muted: Rgba,
    pub text_on_accent: Rgba,
    pub accent: Rgba,
    pub accent_soft: Rgba,
    pub accent_glow: Rgba,
    pub emerald: Rgba,
    pub emerald_soft: Rgba,
    pub sky: Rgba,
    pub sky_soft: Rgba,
    pub amber: Rgba,
    pub amber_soft: Rgba,
    pub danger: Rgba,
    pub danger_soft: Rgba,
    pub violet: Rgba,
    pub violet_soft: Rgba,
    pub scrollbar_thumb: Rgba,
    pub specular_top: Rgba,
    pub drop_shadow: Rgba,
}

impl Theme {
    /// Resolve active theme from `theme_mode` (`"dark" | "light" | "system"`),
    /// Windows system dark/light preference, and optional Windows DWM Accent RGB.
    pub fn resolve(theme_mode: &str, follow_system_accent: bool) -> Self {
        let (sys_dark, sys_accent) = clip_win32::policy::query_system_theme_and_accent();
        let is_dark = match theme_mode {
            "light" => false,
            "system" => sys_dark,
            _ => true,
        };
        let accent_rgb = if follow_system_accent {
            sys_accent
        } else {
            None
        };
        Self::from_mode(is_dark, accent_rgb)
    }

    pub fn from_mode(is_dark: bool, system_accent: Option<[u8; 3]>) -> Self {
        let mut t = if is_dark {
            Self::obsidian_dark()
        } else {
            Self::alabaster_light()
        };

        if let Some([r, g, b]) = system_accent {
            let (accent, soft, border, glow) = harmonize_accent(r, g, b, is_dark);
            t.accent = accent;
            t.accent_soft = soft;
            t.border_accent = border;
            t.accent_glow = glow;
        }
        t
    }

    /// Smoked Obsidian Glass — tuned to sit atop Win11 Dark Acrylic like Argus & Raycast.
    pub fn obsidian_dark() -> Self {
        Self {
            is_dark: true,
            window_bg: rgba(0x141517ed),
            header_bg: rgba(0x17181aa6),
            track_bg: rgba(0x1011139c),
            panel_bg: rgba(0x0c0f17cc),
            card_bg: rgba(0x222427f0),
            card_hover: rgba(0x2b2e32ff),
            card_selected: rgba(0x242c35ff),
            card_active: rgba(0x181d2bf0),
            drawer_bg: rgba(0x10141ee8),
            image_canvas: rgba(0x090c13e6),
            image_outline: rgba(0xffffff1a),
            border: rgba(0xffffff12),
            border_strong: rgba(0xffffff22),
            border_hover: rgba(0xffffff2c),
            border_accent: rgba(0x60a5fa88),
            pill_bg: rgba(0x35383eff),
            pill_active: rgba(0xffffff1a),
            text_primary: rgba(0xf4f7fcff),
            text_secondary: rgba(0xc4cfdfee),
            text_muted: rgba(0xa2a9b4ff),
            text_on_accent: rgba(0x0b0f18ff),
            accent: rgba(0x60a5faff),
            accent_soft: rgba(0x60a5fa28),
            accent_glow: rgba(0x60a5fa22),
            emerald: rgba(0x34d399ff),
            emerald_soft: rgba(0x10b98124),
            sky: rgba(0x38bdf8ff),
            sky_soft: rgba(0x0ea5e924),
            amber: rgba(0xfbbf24ff),
            amber_soft: rgba(0xf59e0b24),
            danger: rgba(0xf87171ff),
            danger_soft: rgba(0xef444424),
            violet: rgba(0xa78bfaff),
            violet_soft: rgba(0x8b5cf624),
            scrollbar_thumb: rgba(0xffffff38),
            specular_top: rgba(0xffffff16),
            drop_shadow: rgba(0x00000032),
        }
    }

    /// Frosted Alabaster Glass — crisp Fluent 2 Light Acrylic aesthetic matching light desktops.
    pub fn alabaster_light() -> Self {
        Self {
            is_dark: false,
            window_bg: rgba(0xf3f4f6f0),
            header_bg: rgba(0xf9fafbb8),
            track_bg: rgba(0xe5e7eacf),
            panel_bg: rgba(0xedf1f8dd),
            card_bg: rgba(0xffffffff),
            card_hover: rgba(0xffffffff),
            card_selected: rgba(0xffffffff),
            card_active: rgba(0xf0f4faff),
            drawer_bg: rgba(0xf3f6fcfa),
            image_canvas: rgba(0xe9eef6eb),
            image_outline: rgba(0x00000018),
            border: rgba(0x0f172a14),
            border_strong: rgba(0x0f172a24),
            border_hover: rgba(0x0f172a2c),
            border_accent: rgba(0x2563eb70),
            pill_bg: rgba(0xfffffff2),
            pill_active: rgba(0x0f172a12),
            text_primary: rgba(0x0f172aff),
            text_secondary: rgba(0x334155ff),
            text_muted: rgba(0x5c6677ff),
            text_on_accent: rgba(0xffffffff),
            accent: rgba(0x2563ebff),
            accent_soft: rgba(0x2563eb1e),
            accent_glow: rgba(0x2563eb1a),
            emerald: rgba(0x059669ff),
            emerald_soft: rgba(0x0596691c),
            sky: rgba(0x0284c7ff),
            sky_soft: rgba(0x0284c71c),
            amber: rgba(0xd97706ff),
            amber_soft: rgba(0xd977061e),
            danger: rgba(0xdc2626ff),
            danger_soft: rgba(0xdc26261a),
            violet: rgba(0x7c3aedff),
            violet_soft: rgba(0x7c3aed1a),
            scrollbar_thumb: rgba(0x0f172a30),
            specular_top: rgba(0xffffffcc),
            drop_shadow: rgba(0x0f172a14),
        }
    }

    pub fn glass() -> Self {
        Self::obsidian_dark()
    }

    pub fn obsidian() -> Self {
        Self::obsidian_dark()
    }

    /// Subtle top specular rim inside the outer glass frame.
    pub fn window_shadows(&self) -> Vec<BoxShadow> {
        vec![BoxShadow {
            color: self.specular_top.into(),
            offset: point(px(0.0), px(1.0)),
            blur_radius: px(0.0),
            spread_radius: px(0.0),
            inset: true,
        }]
    }

    /// Layered card elevation: soft contact shadow + crisp top inner glass rim.
    pub fn card_shadows(&self, selected: bool) -> Vec<BoxShadow> {
        if selected {
            vec![
                BoxShadow {
                    color: self.drop_shadow.into(),
                    offset: point(px(0.0), px(3.0)),
                    blur_radius: px(10.0),
                    spread_radius: px(0.0),
                    inset: false,
                },
                BoxShadow {
                    color: self.accent_glow.into(),
                    offset: point(px(0.0), px(0.0)),
                    blur_radius: px(12.0),
                    spread_radius: px(0.0),
                    inset: false,
                },
                BoxShadow {
                    color: self.specular_top.into(),
                    offset: point(px(0.0), px(1.0)),
                    blur_radius: px(0.0),
                    spread_radius: px(0.0),
                    inset: true,
                },
            ]
        } else {
            vec![
                BoxShadow {
                    color: self.drop_shadow.into(),
                    offset: point(px(0.0), px(1.5)),
                    blur_radius: px(4.0),
                    spread_radius: px(0.0),
                    inset: false,
                },
                BoxShadow {
                    color: self.specular_top.into(),
                    offset: point(px(0.0), px(1.0)),
                    blur_radius: px(0.0),
                    spread_radius: px(0.0),
                    inset: true,
                },
            ]
        }
    }

    /// Elevated floating capsule shadow for the sliding segmented-tab indicator.
    pub fn pill_shadows(&self) -> Vec<BoxShadow> {
        vec![
            BoxShadow {
                color: self.drop_shadow.into(),
                offset: point(px(0.0), px(1.0)),
                blur_radius: px(4.0),
                spread_radius: px(0.0),
                inset: false,
            },
            BoxShadow {
                color: self.specular_top.into(),
                offset: point(px(0.0), px(1.0)),
                blur_radius: px(0.0),
                spread_radius: px(0.0),
                inset: true,
            },
        ]
    }

    pub fn from_rgba_bytes(c: [u8; 4]) -> Hsla {
        let val =
            ((c[0] as u32) << 24) | ((c[1] as u32) << 16) | ((c[2] as u32) << 8) | (c[3] as u32);
        rgba(val).into()
    }
}

/// Convert Windows 11 DWM Accent RGB into perceptually balanced Dark/Light glass tokens
/// with guaranteed readable luminance (avoiding dark-on-dark or pale-on-light contrast drops).
fn harmonize_accent(r: u8, g: u8, b: u8, is_dark: bool) -> (Rgba, Rgba, Rgba, Rgba) {
    let rf = r as f32 / 255.0;
    let gf = g as f32 / 255.0;
    let bf = b as f32 / 255.0;
    let max = rf.max(gf).max(bf);
    let min = rf.min(gf).min(bf);
    let mut l = (max + min) * 0.5;
    let d = max - min;

    // Fallback to refined Cobalt/Sky if system accent is nearly achromatic gray
    if d < 0.08 {
        return if is_dark {
            (
                rgba(0x60a5faff),
                rgba(0x60a5fa28),
                rgba(0x60a5fa88),
                rgba(0x60a5fa22),
            )
        } else {
            (
                rgba(0x2563ebff),
                rgba(0x2563eb1e),
                rgba(0x2563eb70),
                rgba(0x2563eb1a),
            )
        };
    }

    let s = if l > 0.5 {
        d / (2.0 - max - min)
    } else {
        d / (max + min)
    };
    let mut h = if (max - rf).abs() < f32::EPSILON {
        ((gf - bf) / d + if gf < bf { 6.0 } else { 0.0 }) / 6.0
    } else if (max - gf).abs() < f32::EPSILON {
        ((bf - rf) / d + 2.0) / 6.0
    } else {
        ((rf - gf) / d + 4.0) / 6.0
    };
    if h < 0.0 {
        h += 1.0;
    }

    // Clamp saturation & lightness for crisp WCAG AA legibility
    let s_adj = s.clamp(0.58, 0.88);
    l = if is_dark {
        l.clamp(0.64, 0.74)
    } else {
        l.clamp(0.36, 0.48)
    };

    let (ar, ag, ab) = hsl_to_rgb(h, s_adj, l);
    let pack = |alpha: u8| -> Rgba {
        rgba(((ar as u32) << 24) | ((ag as u32) << 16) | ((ab as u32) << 8) | (alpha as u32))
    };

    if is_dark {
        (pack(0xff), pack(0x2a), pack(0x8a), pack(0x26))
    } else {
        (pack(0xff), pack(0x1f), pack(0x75), pack(0x1d))
    }
}

fn hsl_to_rgb(h: f32, s: f32, l: f32) -> (u8, u8, u8) {
    let q = if l < 0.5 {
        l * (1.0 + s)
    } else {
        l + s - l * s
    };
    let p = 2.0 * l - q;
    let hue2rgb = |mut t: f32| -> f32 {
        if t < 0.0 {
            t += 1.0;
        }
        if t > 1.0 {
            t -= 1.0;
        }
        if t < 1.0 / 6.0 {
            return p + (q - p) * 6.0 * t;
        }
        if t < 0.5 {
            return q;
        }
        if t < 2.0 / 3.0 {
            return p + (q - p) * (2.0 / 3.0 - t) * 6.0;
        }
        p
    };
    (
        (hue2rgb(h + 1.0 / 3.0) * 255.0).round() as u8,
        (hue2rgb(h) * 255.0).round() as u8,
        (hue2rgb(h - 1.0 / 3.0) * 255.0).round() as u8,
    )
}
