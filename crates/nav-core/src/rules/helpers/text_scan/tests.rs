use super::*;

#[test]
fn doc_extensions() {
    for name in ["a.md", "A.MD", "b.markdown", "c.rst"] {
        assert!(has_doc_extension(Path::new(name)), "{name}");
    }
    for name in ["a.txt", "md", "a.md.sh", "a"] {
        assert!(!has_doc_extension(Path::new(name)), "{name}");
    }
}
