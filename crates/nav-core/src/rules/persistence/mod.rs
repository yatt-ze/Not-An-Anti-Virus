mod launchd_persistence_plist;

pub use launchd_persistence_plist::{LaunchdPersistenceRule, LAUNCHD_PERSISTENCE_ID};

#[cfg(test)]
mod tests;
