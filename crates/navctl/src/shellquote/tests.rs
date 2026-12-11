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
