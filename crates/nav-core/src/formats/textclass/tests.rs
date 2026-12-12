use super::*;

fn prefix_with(at: usize, byte: u8) -> Vec<u8> {
    let mut v = vec![b'a'; 512];
    for i in (63..512).step_by(64) {
        v[i] = b'\n';
    }
    v[at] = byte;
    v
}

fn evidence(content: &[u8], path: &str) -> Option<bool> {
    match classify_text(content, Path::new(path)) {
        TextClass::Text { container_evidence } => Some(container_evidence),
        TextClass::NotText => None,
    }
}

#[test]
fn serialization_controls_are_evidence() {
    for b in 0u8..0x20 {
        if matches!(b, 0x09 | 0x0A | 0x0C | 0x0D | 0x1B) {
            continue;
        }
        assert_eq!(
            evidence(&prefix_with(100, b), "model"),
            Some(true),
            "byte {b:#04x}"
        );
    }
}

#[test]
fn ordinary_text_bytes_are_not_evidence() {
    for b in [0x09u8, 0x0A, 0x0C, 0x0D, 0x1B, 0x7F, 0x80] {
        assert_eq!(
            evidence(&prefix_with(100, b), "model"),
            Some(false),
            "byte {b:#04x}"
        );
    }
}

/// `n` as a u16 LE length, then an `n`-byte `{...}` header, then text.
fn length_prefixed(n: u16, close_at: usize) -> Vec<u8> {
    let mut v = n.to_le_bytes().to_vec();
    v.push(b'{');
    v.resize(2 + usize::from(n).max(600), b'a');
    v[2 + close_at] = b'}';
    v
}

#[test]
fn length_prefixed_header_is_evidence() {
    // Printable (`*+`) and non-ASCII (`dc 22`) length bytes alike.
    for n in [0x2B2A_u16, 0x22DC] {
        let close = usize::from(n) - 1;
        assert_eq!(evidence(&length_prefixed(n, close), "crl-set"), Some(true));
        assert_eq!(
            evidence(&length_prefixed(n, close - 1), "crl-set"),
            Some(false)
        );
    }
}

#[test]
fn protobuf_header_is_evidence() {
    let mut v = b"\x08\x08\x12\x07pytorch\x1a\x052.1.0:".to_vec();
    for i in 0.. {
        let n = format!("/encoder/layer.{i}/attention/self/query/MatMul");
        v.extend([0x0a, n.len() as u8]);
        v.extend(n.as_bytes());
        if v.len() >= 512 {
            break;
        }
    }
    assert_eq!(evidence(&v, "model"), Some(true));
}

#[test]
fn shebang_and_script_extension_never_carry_evidence() {
    let mut sh = b"#!/bin/sh\n".to_vec();
    sh.resize(512, b'a');
    sh[100] = 0x08;
    assert_eq!(evidence(&sh, "model"), Some(false));
    assert_eq!(evidence(&prefix_with(100, 0x08), "run.sh"), Some(false));
}

#[test]
fn control_byte_after_prefix_is_ignored() {
    let mut v = prefix_with(100, b'a');
    v.extend([b'a'; 100]);
    v.push(0x08);
    assert_eq!(evidence(&v, "model"), Some(false));
}
