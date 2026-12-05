use crate::error::{InvalidInput, Operation};

/// Percent-encode bytes as OSS V4 requires: uppercase hex, and only
/// `A-Z a-z 0-9 - . _ ~` left unescaped.
///
/// `keep_slash` is used for object keys (and copy sources) where `/` is a path
/// separator. Everything else - space, `+`, `%`, UTF-8 bytes, `*`, `(`, `)` - is
/// escaped. OSS rejects `+` as an encoding of space in CanonicalizedResource
/// contexts, so the RFC 3986 `%20` form is always used.
pub fn percent_encode(input: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            }
            b'/' if keep_slash => out.push('/'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Validate a bucket name conservatively.
///
/// Only the characters that OSS documents for bucket names are accepted:
/// lowercase letters, digits, and `-`, 3-63 characters, starting and ending
/// with an alphanumeric character.
pub(crate) fn check_bucket(bucket: &str) -> Result<(), String> {
    if !(3..=63).contains(&bucket.len()) {
        return Err("bucket name must be 3-63 bytes".into());
    }
    if !bucket
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err("bucket name may only contain lowercase ASCII letters, digits and '-'".into());
    }
    if bucket.starts_with('-') || bucket.ends_with('-') {
        return Err("bucket name must start and end with a letter or digit".into());
    }
    Ok(())
}

/// Validate a bucket-name marker used by `ListBuckets`.
///
/// A previous `NextMarker` from OSS is a valid bucket name, but the marker is
/// not validated as a new bucket name to create: it only needs to be a
/// non-empty, control-free string. OSS may also return an empty `NextMarker`
/// when the last page is reached; callers should not send that value.
pub(crate) fn check_bucket_marker(marker: &str) -> Result<(), String> {
    if marker.is_empty() {
        return Err("bucket marker must not be empty".into());
    }
    if marker.len() > 255 {
        return Err("bucket marker must be at most 255 bytes".into());
    }
    if marker.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err("bucket marker must not contain control characters".into());
    }
    Ok(())
}

/// Validate a multipart `key-marker` / `NextKeyMarker` cursor.
///
/// The value is an opaque key cursor echoed by OSS, not a request object path:
/// it is sent as a query value and percent-encoded, so it is not subject to
/// [`check_key`] path rules. For example, a decoded `%0A` newline is a valid
/// cursor. Only the documented key length and a non-empty value are enforced.
pub(crate) fn check_key_marker(marker: &str) -> Result<(), String> {
    if marker.is_empty() {
        return Err("key marker must not be empty".into());
    }
    if marker.len() > 1023 {
        return Err("key marker must be at most 1023 bytes".into());
    }
    Ok(())
}

/// Validate an opaque `versionId` or `version-id-marker` query value.
///
/// Version ids are service-generated opaque strings, not object keys or paths.
/// They are always sent as query values and percent-encoded, so `/`, `+`, and
/// `=` are allowed. Only the unsafe gaps are rejected: empty values, ASCII
/// controls, and an excessive length. The value is otherwise retained exactly.
pub(crate) fn check_version_id(version_id: &str) -> Result<(), String> {
    if version_id.is_empty() {
        return Err("version id must not be empty".into());
    }
    if version_id.len() > 1024 {
        return Err("version id must be at most 1024 bytes".into());
    }
    if version_id.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err("version id must not contain control characters".into());
    }
    Ok(())
}

/// Validate an object key (or copy source key).
///
/// Raw keys are accepted (including spaces, `+`, `%`, and UTF-8) except for the
/// documented unsafe gaps:
///
/// * empty keys;
/// * keys containing ASCII control characters (invalid in HTTP/XML);
/// * keys with a `.` or `..` segment (path traversal ambiguity);
/// * keys starting with `/` (OSS expects the key without a leading slash).
pub(crate) fn check_key(key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err("object key must not be empty".into());
    }
    if key.len() > 1023 {
        return Err("object key must be at most 1023 bytes".into());
    }
    if key.starts_with('/') {
        return Err("object key must not start with '/'".into());
    }
    for byte in key.bytes() {
        // C0 control bytes are not valid in HTTP header values or XML 1.0
        // text, so they are rejected before anything is sent.
        if byte < 0x20 {
            return Err("object key must not contain ASCII control characters".into());
        }
    }
    for segment in key.split('/') {
        if segment == "." || segment == ".." {
            return Err("object key must not contain '.' or '..' path segments".into());
        }
    }
    Ok(())
}

/// Validate an upload id: non-empty and limited to printable ASCII.
pub(crate) fn check_upload_id(upload_id: &str) -> Result<(), String> {
    if upload_id.is_empty() {
        return Err("upload id must not be empty".into());
    }
    if !upload_id.bytes().all(|byte| (0x21..=0x7E).contains(&byte)) {
        return Err("upload id must be printable ASCII without spaces".into());
    }
    Ok(())
}

/// Validate a part number against the OSS 1..=10000 range.
pub(crate) fn check_part_number(part_number: u32) -> Result<(), String> {
    if !(1..=10_000).contains(&part_number) {
        return Err("part number must be within 1..=10000".into());
    }
    Ok(())
}

/// Validate the `max-parts` range: 1..=1000.
pub(crate) fn check_max_parts(max_parts: u32) -> Result<(), String> {
    if !(1..=1000).contains(&max_parts) {
        return Err("max_parts must be within 1..=1000".into());
    }
    Ok(())
}

/// Validate a listing `prefix` (or `delimiter`-friendly search prefix).
///
/// An empty prefix is valid and means "no narrowing". A prefix is not an object
/// key and is not path-normalized by OSS, so dot segments are allowed; only the
/// documented unsafe gaps are rejected (leading `/`, control characters, over
/// 1023 bytes).
pub(crate) fn check_prefix(prefix: &str) -> Result<(), String> {
    if prefix.len() > 1023 {
        return Err("prefix must be at most 1023 bytes".into());
    }
    if prefix.starts_with('/') {
        return Err("prefix must not start with '/'".into());
    }
    if prefix.bytes().any(|byte| byte < 0x20) {
        return Err("prefix must not contain ASCII control characters".into());
    }
    Ok(())
}

/// Validate a listing `prefix` for a native listing that always requests
/// `encoding-type=url`.
///
/// The official ListObjects and ListObjectVersions contract explicitly permits
/// a `delimiter`, `marker`, or `prefix` containing characters XML 1.0 cannot
/// represent (for example `U+0001`) when `encoding-type` is specified: the
/// request value is percent-encoded and OSS URL-encodes the echoed `Prefix`,
/// `Delimiter`, `Marker`, `NextMarker`, and `Key`, so those values round-trip.
/// This check therefore keeps the documented 1023-byte bound and the
/// leading-slash path ambiguity but does not reject control characters. It is
/// deliberately separate from [`check_prefix`] so ListObjectsV2 keeps its
/// existing validation.
pub(crate) fn check_encoded_prefix(prefix: &str) -> Result<(), String> {
    if prefix.len() > 1023 {
        return Err("prefix must be at most 1023 bytes".into());
    }
    if prefix.starts_with('/') {
        return Err("prefix must not start with '/'".into());
    }
    Ok(())
}

/// Validate `max-keys` / `max-uploads`: 1..=1000.
///
/// OSS documents `max-keys` for both native listings as "greater than 0 and
/// less than or equal to 1000", so `0` is not a legitimate request and is
/// rejected before any request is sent.
pub(crate) fn check_max_keys(max_keys: u32) -> Result<(), String> {
    if !(1..=1000).contains(&max_keys) {
        return Err("max_keys must be within 1..=1000".into());
    }
    Ok(())
}

/// Validate the `days` value of `RestoreObject`: 1..=365.
pub(crate) fn check_restore_days(days: u32) -> Result<(), String> {
    if !(1..=365).contains(&days) {
        return Err("restore days must be within 1..=365".into());
    }
    Ok(())
}

/// Validate a delete-multiple object list: 1..=1000 keys.
pub(crate) fn check_delete_keys(len: usize) -> Result<(), String> {
    if !(1..=1000).contains(&len) {
        return Err("DeleteMultipleObjects accepts 1..=1000 keys per request".into());
    }
    Ok(())
}

pub(crate) fn validate_bucket(operation: Operation, bucket: &str) -> Result<(), InvalidInput> {
    check_bucket(bucket).map_err(|message| InvalidInput::new(Some(operation), message))
}

pub(crate) fn validate_key(operation: Operation, key: &str) -> Result<(), InvalidInput> {
    check_key(key).map_err(|message| InvalidInput::new(Some(operation), message))
}

/// Build the wire/canonical query string from decoded parameters.
///
/// Parameters are percent-encoded with uppercase hex, sorted by encoded name,
/// and an empty/absent value is emitted as a bare name (no `=`) as OSS V4
/// canonicalization requires for subresources such as `?uploads` and
/// `?versioning`. Space becomes `%20`, never `+`.
pub(crate) fn query_string(query: &[(String, Option<String>)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(name, value)| {
            (
                percent_encode(name, false),
                value
                    .as_deref()
                    .map(|value| percent_encode(value, false))
                    .unwrap_or_default(),
            )
        })
        .collect();
    pairs.sort();
    let mut out = String::new();
    for (name, value) in pairs {
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(&name);
        if !value.is_empty() {
            out.push('=');
            out.push_str(&value);
        }
    }
    out
}

/// Decode `%XX` escapes without treating `+` as space.
///
/// `encoding-type=url` uses percent encoding; literal `+` in a key must remain
/// a plus, not be rewritten to a space.
pub(crate) fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err("truncated percent escape".into());
            }
            let high = hex_value(bytes[index + 1]).ok_or("invalid percent escape")?;
            let low = hex_value(bytes[index + 2]).ok_or("invalid percent escape")?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "decoded value is not valid UTF-8".into())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Compute the RFC 1321 MD5 digest used by `Content-MD5`.
///
/// OSS requires the base64-encoded MD5 of the exact request body for
/// `DeleteMultipleObjects`. The SDK computes it locally so the body and the
/// signed digest are always derived from the same bytes.
pub(crate) fn md5(input: &[u8]) -> [u8; 16] {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    // Pre-existing MD5 implementation uses constant-size chunks; as_chunks
    // is unavailable on older Rust so we keep chunks_exact.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    for chunk in padded.chunks_exact(64) {
        let mut words = [0u32; 16];
        for (index, word) in words.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[index * 4],
                chunk[index * 4 + 1],
                chunk[index * 4 + 2],
                chunk[index * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for index in 0..64 {
            let (function, word_index) = match index {
                0..=15 => ((b & c) | (!b & d), index),
                16..=31 => ((d & b) | (!d & c), (5 * index + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * index + 5) % 16),
                _ => (c ^ (b | !d), (7 * index) % 16),
            };
            let next = a
                .wrapping_add(function)
                .wrapping_add(K[index])
                .wrapping_add(words[word_index]);
            let shifted = next.rotate_left(SHIFTS[index]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(shifted);
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    for (index, word) in [a0, b0, c0, d0].iter().enumerate() {
        digest[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    digest
}

/// Base64-encode with the standard `+/` alphabet and `=` padding, as required
/// for `Content-MD5` and the `x-oss-err` header.
pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let bytes = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(bytes[0] >> 2) as usize] as char);
        out.push(TABLE[(((bytes[0] & 0x03) << 4) | (bytes[1] >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((bytes[1] & 0x0f) << 2) | (bytes[2] >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(bytes[2] & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// An ETag value as returned by OSS.
///
/// OSS returns ETags including their surrounding double quotes. The quotes are
/// preserved verbatim and reused as-is for `CompleteMultipartUpload` and
/// conditional requests.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ETag(String);

impl ETag {
    /// Wrap a wire ETag. Surrounding double quotes are kept as supplied.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Parse an ETag from a header or response body node.
    ///
    /// Leading/trailing whitespace is trimmed; quotes are preserved. An empty
    /// value or one containing ASCII control characters is rejected.
    pub fn parse(value: &str) -> Result<Self, String> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err("ETag must not be empty".into());
        }
        if trimmed.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Err("ETag must not contain control characters".into());
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Whether this value is safe to place in a header or XML text.
    pub fn is_wire_safe(&self) -> bool {
        !self.0.is_empty() && !self.0.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    }

    /// The wire form, including quotes when OSS supplied them.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The value without surrounding quotes, for comparisons that need it.
    pub fn without_quotes(&self) -> &str {
        self.0
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .unwrap_or(&self.0)
    }
}

impl std::fmt::Display for ETag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encoding_is_uppercase_and_rfc3986() {
        assert_eq!(
            percent_encode("/a b+c%d/e~f*", true),
            "/a%20b%2Bc%25d/e~f%2A"
        );
        assert_eq!(percent_encode("a/b", false), "a%2Fb");
        assert_eq!(percent_encode("测试", false), "%E6%B5%8B%E8%AF%95");
    }

    #[test]
    fn keys_preserve_slashes_but_escape_plus_and_space() {
        assert_eq!(
            percent_encode("dir/a b+é.txt", true),
            "dir/a%20b%2B%C3%A9.txt"
        );
    }

    #[test]
    fn rejects_traversal_and_empty_segments() {
        assert!(check_key("a/../b").is_err());
        assert!(check_key("a/./b").is_err());
        assert!(check_key("a//b").is_ok());
        assert!(check_key("../a").is_err());
        assert!(check_key("a/..").is_err());
        assert!(check_key("/a").is_err());
        assert!(check_key("").is_err());
        assert!(check_key("a\r\nb").is_err());
        assert!(check_key("a\x01b").is_err());
        // The raw string "." is a rejected segment, but "a.b" is fine.
        assert!(check_key(".").is_err());
        assert!(check_key("a.b/c").is_ok());
        assert!(check_key("dir/a b+%.txt").is_ok());
    }

    #[test]
    fn etag_quotes_are_preserved() {
        let etag = ETag::parse("\"ABC123\"").unwrap();
        assert_eq!(etag.as_str(), "\"ABC123\"");
        assert_eq!(etag.without_quotes(), "ABC123");
        assert!(ETag::parse("  ").is_err());
    }

    #[test]
    fn md5_matches_rfc1321_vectors() {
        let hex = |digest: [u8; 16]| {
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(hex(md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(md5(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            hex(md5(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            )),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"Hello"), "SGVsbG8=");
    }

    #[test]
    fn listing_prefix_limits_are_enforced() {
        assert!(check_prefix("").is_ok());
        assert!(check_prefix("dir/").is_ok());
        assert!(check_prefix("/abs").is_err());
        assert!(check_prefix("bad\nprefix").is_err());
        // The native ListObjects/ListObjectVersions path always requests
        // encoding-type=url, so XML-1.0-inexpressible characters are allowed.
        assert!(check_encoded_prefix("bad\nprefix").is_ok());
        assert!(check_encoded_prefix("ctl\u{1}%2F").is_ok());
        assert!(check_encoded_prefix(&"p".repeat(1023)).is_ok());
        assert!(check_encoded_prefix(&"p".repeat(1024)).is_err());
        assert!(check_encoded_prefix("/abs").is_err());
        assert!(check_bucket_marker("").is_err());
        assert!(check_bucket_marker("bucket-ok").is_ok());
        assert!(check_bucket_marker("bad\tmarker").is_err());
        assert!(check_key_marker("").is_err());
        assert!(check_key_marker("part\nname").is_ok());
        assert!(check_key_marker(&"k".repeat(1023)).is_ok());
        assert!(check_key_marker(&"k".repeat(1024)).is_err());
        assert!(check_version_id("").is_err());
        assert!(check_version_id("CAEQ+abc/def=").is_ok());
        assert!(check_version_id("bad\nid").is_err());
        assert!(check_version_id(&"v".repeat(1024)).is_ok());
        assert!(check_version_id(&"v".repeat(1025)).is_err());
        assert!(check_max_keys(0).is_err());
        assert!(check_max_keys(1000).is_ok());
        assert!(check_max_keys(1001).is_err());
        assert!(check_restore_days(0).is_err());
        assert!(check_restore_days(1).is_ok());
        assert!(check_restore_days(365).is_ok());
        assert!(check_restore_days(366).is_err());
        assert!(check_delete_keys(0).is_err());
        assert!(check_delete_keys(1000).is_ok());
        assert!(check_delete_keys(1001).is_err());
    }
}
