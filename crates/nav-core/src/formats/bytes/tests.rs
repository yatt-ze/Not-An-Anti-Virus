use super::*;

#[test]
fn reads_in_range() {
    let d = [1, 2, 3, 4, 5, 6, 7, 8, 9];
    assert_eq!(be_u16(&d, 0), Some(0x0102));
    assert_eq!(le_u16(&d, 0), Some(0x0201));
    assert_eq!(be_u32(&d, 5), Some(0x0607_0809));
    assert_eq!(le_u32(&d, 5), Some(0x0908_0706));
    assert_eq!(be_u64(&d, 1), Some(0x0203_0405_0607_0809));
    assert_eq!(le_u64(&d, 1), Some(0x0908_0706_0504_0302));
}

#[test]
fn short_or_overflow_is_none() {
    let d = [0u8; 8];
    assert_eq!(be_u16(&d, 7), None);
    assert_eq!(le_u32(&d, 5), None);
    assert_eq!(be_u64(&d, 1), None);
    assert_eq!(le_u64(&d, usize::MAX), None);
    assert_eq!(be_u32(&d, usize::MAX - 1), None);
}
