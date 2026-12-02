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
}
