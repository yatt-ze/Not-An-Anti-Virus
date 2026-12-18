//! Shell fragments shared by the guest scripts of the VM runners (§11.1a,
//! §11.1b). Each macro expands to a string literal for use in `concat!`.

/// Strict mode, the cargo env, `cd $HOME`, and `step CMD...`: runs CMD and
/// exits 1 unless it exited 0 or 2.
macro_rules! head {
    () => {
        r#"set -eu
if [ -f "$HOME/.cargo/env" ]; then . "$HOME/.cargo/env"; fi
cd "$HOME"
step() {
  st=0
  "$@" || st=$?
  case $st in 0|2) ;; *) exit 1 ;; esac
}
"#
    };
}

/// Fresh `nav` checkout of `$new` from the bundle under refs `$ns`; leaves
/// the shell in `nav`.
macro_rules! checkout {
    () => {
        r#"rm -rf nav out
git init --quiet nav
cd nav
git fetch --quiet ../nav.bundle "refs/$ns/*:refs/$ns/*"
git checkout --quiet --detach "$new"
"#
    };
}

pub(crate) use {checkout, head};
