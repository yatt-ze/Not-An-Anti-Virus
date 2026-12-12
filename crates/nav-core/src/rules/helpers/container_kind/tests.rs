use super::*;

fn embedded(buf: Vec<u8>) -> ScanContext {
    ScanContext::from_embedded_bytes("x.dmg", buf, false)
}

fn with_magic_at(len: usize, at: usize, magic: &[u8]) -> ScanContext {
    let mut buf = vec![0u8; len];
    buf[at..at + magic.len()].copy_from_slice(magic);
    embedded(buf)
}

fn format_of(ctx: &ScanContext) -> Option<&'static str> {
    disk_image_format(ctx).expect("readable")
}

#[test]
fn near_misses_are_not_disk_images() {
    let cases: &[(usize, &[u8])] = &[
        (0, b"encrcdsb"),
        (0, b"spro"),
        (512, b"EFI PARU"),
        (32, b"NXSC"),
        (1024, b"H+\x00\x05"),
        (1024, b"HX\x00\x04"),
        (1024, b"H+\x00\x03"),
        (0x8001, b"CD002"),
    ];
    for &(at, magic) in cases {
        let ctx = with_magic_at(0x9000, at, magic);
        assert_eq!(format_of(&ctx), None, "{magic:?} at {at}");
    }
}

#[test]
fn buffers_too_short_for_a_probe_are_not_disk_images() {
    // Magic ends exactly at the buffer end vs. one byte short of it.
    assert_eq!(
        format_of(&with_magic_at(0x8001 + 5, 0x8001, b"CD001")),
        Some("ISO 9660")
    );
    let mut short = vec![0u8; 0x8001 + 4];
    short[0x8001..].copy_from_slice(b"CD00");
    assert_eq!(format_of(&embedded(short)), None);
    assert_eq!(format_of(&embedded(b"EFI PART".to_vec())), None);
    assert_eq!(format_of(&embedded(Vec::new())), None);
}
