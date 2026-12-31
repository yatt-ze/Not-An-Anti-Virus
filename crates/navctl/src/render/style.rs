//! Tier styling: colour and glyphs, and the verdict groups.

use super::*;

/// Colour and glyphs, both off for piped output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    pub color: bool,
    pub glyphs: bool,
}

impl Style {
    #[cfg(test)]
    pub const PLAIN: Style = Style {
        color: false,
        glyphs: false,
    };

    /// Colour on a terminal with `NO_COLOR` unset; glyphs on any terminal.
    pub fn detect() -> Style {
        let ui = Ui::detect();
        Style {
            color: ui.out_color,
            glyphs: ui.out_tty,
        }
    }

    pub(super) fn paint(self, code: &str, s: &str) -> String {
        Ui::paint(self.color, code, s)
    }

    pub(super) fn dim(self, s: &str) -> String {
        self.paint("2", s)
    }

    /// A path or name made safe to print.
    pub(super) fn text(self, s: &str) -> String {
        terminal_safe(s).into_owned()
    }

    /// A description or note made safe to print; plain output keeps to ASCII
    /// punctuation. Never for paths.
    pub(super) fn prose(self, s: &str) -> String {
        let safe = terminal_safe(s);
        if self.glyphs {
            safe.into_owned()
        } else {
            safe.replace(" — ", " - ")
        }
    }

    /// `s` cut to `max` characters, ending in an ellipsis.
    pub(super) fn clip(self, s: &str, max: usize) -> String {
        if width(s) <= max {
            return s.to_string();
        }
        let (ell, keep) = if self.glyphs {
            ("…", max - 1)
        } else {
            ("...", max - 3)
        };
        format!("{}{ell}", s.chars().take(keep).collect::<String>())
    }

    pub(super) fn dot(self) -> &'static str {
        if self.glyphs {
            "·"
        } else {
            "-"
        }
    }
}

/// Verdict groups, most serious first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Tier {
    HighRisk,
    Suspicious,
    NotChecked,
    Minor,
    Clean,
}

impl Tier {
    pub(super) fn of(r: &ScanResult) -> Tier {
        match r.recommendation {
            Recommendation::NotifyAndSuggestQuarantine => Tier::HighRisk,
            Recommendation::Notify => Tier::Suspicious,
            Recommendation::NoAction if r.completeness != ScanCompleteness::Complete => {
                Tier::NotChecked
            }
            Recommendation::NoAction if r.score > 0 => Tier::Minor,
            Recommendation::NoAction => Tier::Clean,
        }
    }

    pub(super) fn alert(self) -> bool {
        self <= Tier::Suspicious
    }

    fn glyph(self) -> &'static str {
        match self {
            Tier::HighRisk => "✖",
            Tier::Suspicious => "▲",
            Tier::NotChecked => "?",
            Tier::Minor => "·",
            Tier::Clean => "✓",
        }
    }

    fn code(self) -> &'static str {
        match self {
            Tier::HighRisk => "1;31",
            Tier::Suspicious => "1;33",
            Tier::NotChecked => "35",
            Tier::Minor => "2",
            Tier::Clean => "32",
        }
    }

    /// The word in a headline.
    pub(super) fn word(self) -> &'static str {
        match self {
            Tier::HighRisk => "High risk",
            Tier::Suspicious => "Suspicious",
            Tier::NotChecked => "Not fully checked",
            Tier::Minor => "No action, minor signals",
            Tier::Clean => "No findings",
        }
    }

    /// The word in a group heading or a file block.
    pub(super) fn group_word(self) -> &'static str {
        match self {
            Tier::Minor => "Minor signals",
            Tier::Clean => "No findings",
            t => t.word(),
        }
    }

    /// `text` led by the tier glyph, in the tier's colour.
    pub(super) fn lead(self, style: Style, text: &str) -> String {
        if style.glyphs {
            style.paint(self.code(), &format!("{} {text}", self.glyph()))
        } else {
            text.to_string()
        }
    }
}
