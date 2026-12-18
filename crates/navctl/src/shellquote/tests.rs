use super::*;

#[test]
fn shell_quoting() {
    let q = |s: &str| shell_arg(Path::new(s));
    assert_eq!(q("/Users/a/Downloads/x.dmg"), "/Users/a/Downloads/x.dmg");
    assert_eq!(q("a b"), "'a b'");
    assert_eq!(q("it's"), "'it'\\''s'");
    assert_eq!(q("~/x"), "'~/x'");
    assert_eq!(q("a~b"), "a~b");
    assert_eq!(q("-rf"), "./-rf");
    assert_eq!(q("a$b;c"), "'a$b;c'");
    assert_eq!(q("100%"), "100%");
    assert_eq!(q("=cmd"), "'=cmd'");
    assert_eq!(q("a=b"), "a=b");
    assert_eq!(q("-x y"), "'./-x y'");
}

/// Strings go through the same rules as paths: a comma and a leading `=`
/// are quoted, an empty string is `''`, control bytes are ANSI-C.
#[test]
fn word_quoting() {
    assert_eq!(shell_word("/a/b-c.d"), "/a/b-c.d");
    assert_eq!(shell_word("/a b"), "'/a b'");
    assert_eq!(shell_word("/a'b"), "'/a'\\''b'");
    assert_eq!(shell_word("/a,b"), "'/a,b'");
    assert_eq!(shell_word("=x"), "'=x'");
    assert_eq!(shell_word(""), "''");
    assert_eq!(shell_word("/a\nb"), "$'/a\\x0ab'");
}

#[test]
fn home_relative() {
    assert!(is_home_relative("~/.local/bin/navctl"));
    assert!(!is_home_relative("~/a b"));
    assert!(!is_home_relative("~/a,b"));
    assert!(!is_home_relative("/x"));
    assert!(!is_home_relative("~x/y"));
}
