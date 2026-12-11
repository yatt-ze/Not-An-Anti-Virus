use super::*;

#[test]
fn shell_words() {
    assert_eq!(shell_word("/a/b-c.d"), "/a/b-c.d");
    assert_eq!(shell_word("/a b"), "'/a b'");
    assert_eq!(shell_word("/a'b"), "'/a'\\''b'");
}
