//! Cancel signal state: SIGINT/SIGTERM/SIGHUP set [`CANCEL`], which the main
//! thread and the hdiutil wrappers poll.

use std::sync::atomic::{AtomicI32, Ordering};

/// Signal number received (SIGINT/SIGTERM/SIGHUP), or 0.
pub(super) static CANCEL: AtomicI32 = AtomicI32::new(0);

pub(super) fn cancelled() -> bool {
    CANCEL.load(Ordering::SeqCst) != 0
}

pub(super) extern "C" fn on_signal(sig: libc::c_int) {
    CANCEL.store(sig, Ordering::SeqCst);
}

/// Sets SIGINT/SIGTERM/SIGHUP to `handler`: [`on_signal`], which only sets
/// [`CANCEL`] for the main thread to act on, or `SIG_DFL`.
pub(super) fn set_signal_handlers(handler: libc::sighandler_t) {
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: a zeroed sigaction is valid; `on_signal` only does an
        // atomic store, which is async-signal-safe.
        let rc = unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handler;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut())
        };
        if rc != 0 {
            nav_core::safe_eprintln!(
                "navctl: could not set a handler for signal {sig}: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}
