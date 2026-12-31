use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::*;

#[test]
fn cache_dir_utf8() {
    let args = |cache: &Path| CommonArgs {
        manifest: None,
        cache: Some(cache.to_path_buf()),
    };
    let good = args(Path::new("/t/cache")).cache_dir().unwrap();
    assert_eq!(good, Path::new("/t/cache"));
    let bad = Path::new(OsStr::from_bytes(b"/t/\xff"));
    assert!(args(bad).cache_dir().is_err());
    assert!(text_dir("stage dir", bad.to_path_buf()).is_err());
}
