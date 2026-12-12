pub(crate) mod credential_phish;
mod credential_stores;
pub(crate) mod quarantine_strip_exec;
pub(crate) mod suspicious_strings;
pub(crate) mod terminal_kill;

pub use credential_phish::CredentialPhishRule;
pub use credential_stores::CredentialStoresRule;
pub use quarantine_strip_exec::QuarantineStripRule;
pub use suspicious_strings::SuspiciousStringsRule;
pub use terminal_kill::TerminalKillRule;

#[cfg(test)]
mod tests;
