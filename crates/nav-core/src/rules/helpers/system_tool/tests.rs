use super::*;

#[test]
fn path_is_line_safe_true_for_a_normal_path() {
    assert!(path_is_line_safe(std::path::Path::new("/tmp/normal/tool")));
}

#[test]
fn path_is_line_safe_false_for_paths_with_line_breaks() {
    assert!(!path_is_line_safe(std::path::Path::new(
        "/tmp/flags=0x20000\nCodeDirectory v=20400 flags=0x2(adhoc)"
    )));
    assert!(!path_is_line_safe(std::path::Path::new(
        "/tmp/flags=0x20000\rmore"
    )));
}
