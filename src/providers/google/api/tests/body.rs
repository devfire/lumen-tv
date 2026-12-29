use super::super::body::{ERROR_EXCERPT_CHARS, body_excerpt};

#[test]
fn body_excerpt_handles_empty_and_invalid_utf8() {
    assert_eq!(body_excerpt(b""), "empty body");
    assert_eq!(body_excerpt(b" \n\t"), "empty body");
    assert_eq!(body_excerpt(b"\xff\xfe err "), "\u{FFFD}\u{FFFD} err");
    assert_eq!(
        body_excerpt(&[b'a'; ERROR_EXCERPT_CHARS]),
        "a".repeat(ERROR_EXCERPT_CHARS)
    );
}
