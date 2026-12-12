use super::*;

fn high_entropy_blob(len: usize) -> Vec<u8> {
    crate::test_support::xorshift_bytes(len)
}

#[test]
fn zero_bytes_all_same_is_low_entropy() {
    let data = vec![0u8; 4096];
    assert!(shannon_entropy(&data) < 1.0);
}

#[test]
fn uniform_random_bytes_are_high_entropy() {
    assert!(shannon_entropy(&high_entropy_blob(65536)) > 7.5);
}

/// The histogram helper backing the streamed path must agree exactly
/// with the whole-buffer helper it now shares its core with.
#[test]
fn histogram_entropy_matches_shannon_entropy() {
    let cycled_256: Vec<u8> = (0..4096u32).map(|i| (i % 256) as u8).collect();
    for data in [
        vec![0u8; 4096],
        cycled_256,
        high_entropy_blob(65536),
        Vec::new(),
    ] {
        let mut counts = [0u64; 256];
        for &b in &data {
            counts[b as usize] += 1;
        }
        assert_eq!(
            entropy_from_histogram(&counts, data.len() as u64),
            shannon_entropy(&data)
        );
    }
}
