use super::*;

fn decode_stop(input: &[u8], max_output: usize) -> Vec<u8> {
    decode_bounded(input, max_output, OnInvalid::Stop).0
}

fn decode_skip(input: &[u8], max_output: usize) -> Vec<u8> {
    decode_bounded(input, max_output, OnInvalid::Skip).0
}

#[test]
fn decode_bounded_returns_alphabet_count() {
    let (decoded, count) = decode_bounded(b"Zm9v\r\n!YmFy==", usize::MAX, OnInvalid::Skip);
    assert_eq!(decoded, b"foobar");
    assert_eq!(count, 8, "\\r\\n, '!', and '=' padding don't count");
}

#[test]
fn decode_rfc4648_vectors() {
    assert_eq!(decode_stop(b"", usize::MAX), b"");
    assert_eq!(decode_stop(b"Zg==", usize::MAX), b"f");
    assert_eq!(decode_stop(b"Zm9vYmFy", usize::MAX), b"foobar");
    assert_eq!(decode_skip(b"Zm9vYmFy", usize::MAX), b"foobar");
}

#[test]
fn decode_crlf_wrapped_input_matches_unwrapped() {
    // "foobar" split across a CRLF-wrapped line.
    assert_eq!(decode_stop(b"Zm9v\r\nYmFy", usize::MAX), b"foobar");
}

#[test]
fn decode_stops_at_invalid_char() {
    // "Zm9v" -> "foo"; '!' is not in the alphabet and ends decoding.
    assert_eq!(decode_stop(b"Zm9v!YmFy", usize::MAX), b"foo");
}

#[test]
fn decode_skips_invalid_char() {
    // Same input, tolerant mode: '!' is dropped and decoding continues.
    assert_eq!(decode_skip(b"Zm9v!YmFy", usize::MAX), b"foobar");
}

#[test]
fn decode_odd_length_and_stray_padding_do_not_panic() {
    assert_eq!(decode_stop(b"A", usize::MAX), b"");
    assert_eq!(decode_stop(b"A=B", usize::MAX), b"");
    assert_eq!(decode_stop(b"====", usize::MAX), b"");
}

#[test]
fn stop_and_skip_diverge_on_embedded_padding() {
    // Stop mode treats padding as ending the run — 'C' arriving after
    // "AB==" is malformed and halts decoding, so only the partial "AB"
    // group (still under 4 symbols) is emitted. Skip mode (plist's
    // tolerant reader) treats the stray '=' as noise and keeps
    // collecting symbols, completing the group.
    assert_eq!(
        decode_stop(b"AB==CD", usize::MAX),
        decode_stop(b"AB", usize::MAX)
    );
    assert_eq!(
        decode_skip(b"AB==CD", usize::MAX),
        decode_skip(b"ABCD", usize::MAX)
    );
}

#[test]
fn decode_respects_output_cap() {
    let encoded = b"Zm9vYmFyYmF6cXV1eA=="; // "foobarbazquux"
    assert_eq!(decode_stop(encoded, 3), b"foo");
    assert_eq!(decode_skip(encoded, 3), b"foo");
}
