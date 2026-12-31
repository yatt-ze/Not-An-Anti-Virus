//! Terminal styling shared by every `navctl` command: colour and glyphs only
//! on a terminal with `NO_COLOR` unset (§8).

use std::io::IsTerminal;

use crate::lifecycle::{san, Failure};

/// Output styling: colour per stream, only on a terminal with `NO_COLOR` unset.
pub(crate) struct Ui {
    pub(crate) out_tty: bool,
    pub(crate) out_color: bool,
    pub(crate) err_color: bool,
}

impl Ui {
    pub(crate) fn detect() -> Ui {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        #[allow(clippy::disallowed_methods, reason = "terminal query; writes nothing")]
        let out_tty = std::io::stdout().is_terminal();
        #[allow(clippy::disallowed_methods, reason = "terminal query; writes nothing")]
        let err_tty = std::io::stderr().is_terminal();
        Ui {
            out_tty,
            out_color: out_tty && !no_color,
            err_color: err_tty && !no_color,
        }
    }

    pub(crate) fn paint(on: bool, code: &str, s: &str) -> String {
        if on {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub(crate) fn out(&self, line: &str) {
        nav_core::raw_println!("{line}");
    }

    pub(crate) fn head(&self, s: &str) {
        self.out(&Self::paint(self.out_color, "1", s));
    }

    pub(crate) fn step(&self, s: &str) {
        let tick = if self.out_tty { "✓" } else { "-" };
        self.out(&format!(
            "  {} {s}",
            Self::paint(self.out_color, "32", tick)
        ));
    }

    pub(crate) fn note(&self, s: &str) {
        let dot = if self.out_tty { "·" } else { "-" };
        self.out(&format!("  {} {s}", Self::paint(self.out_color, "33", dot)));
    }

    pub(crate) fn detail(&self, s: &str) {
        self.out(&format!("    {}", Self::paint(self.out_color, "2", s)));
    }

    /// A command to copy, highlighted for stdout.
    pub(crate) fn cmd(&self, s: &str) -> String {
        Self::paint(self.out_color, "36", &san(s))
    }

    pub(crate) fn error(&self, f: &Failure) {
        let mut text = format!(
            "{} {}\n",
            Self::paint(self.err_color, "1;31", "error:"),
            f.msg
        );
        for d in &f.detail {
            text.push_str(&format!("  {d}\n"));
        }
        text.push_str(&f.next);
        if let Some(c) = &f.cmd {
            text.push(' ');
            text.push_str(&Self::paint(self.err_color, "36", &san(c)));
        }
        text.push('\n');
        nav_core::engine::presentation::emit(true, &text);
    }
}

#[cfg(test)]
mod tests;
