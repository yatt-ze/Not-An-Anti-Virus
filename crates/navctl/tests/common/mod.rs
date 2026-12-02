use std::io;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::Duration;

/// Retry transient executable-file contention in parallel integration tests.
pub(super) fn retry_etxtbsy<T>(mut run: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..100 {
        match run() {
            Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) => {
                thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }

    run()
}

pub(super) trait CommandOutputExt {
    fn output_retry(&mut self) -> io::Result<Output>;
}

impl CommandOutputExt for Command {
    fn output_retry(&mut self) -> io::Result<Output> {
        self.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        retry_etxtbsy(|| self.spawn())?.wait_with_output()
    }
}
