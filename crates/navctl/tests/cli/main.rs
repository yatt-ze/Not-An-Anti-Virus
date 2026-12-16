//! The `navctl` integration tests, built as one test binary (#538).

#[cfg(unix)]
mod common;

mod closed_stdout;
mod exit_codes;
mod help_text;
mod install_script;
mod rules_list;
mod rules_test_gaps;
mod scan_bundle;
mod scan_disk_image;
mod scan_special_file;
mod scan_unmounted_reason;
mod service_install_no_navd;
mod terminal_safe_output;
mod uninstall;
mod update;
