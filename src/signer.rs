use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, UtcOffset};

use crate::encoding::percent_encode;

const ALGORITHM: &str = "OSS4-HMAC-SHA256";
const TERMINATOR: &str = "aliyun_v4_request";
const SIGNING_KEY_PREFIX: &str = "aliyun_v4";

/// One signed header, exactly as it is transmitted.
#[derive(Clone, Debug)]
pub(crate) struct Header {
    pub name: String,
    pub value: String,
}

/// Inputs to a V4 header signature.
pub(crate) struct SigningInput<'a> {
    pub method: &'a str,
    pub region: &'a str,
    /// `None` for service-level requests (`ListBuckets`), whose canonical URI
    /// is `/`.
    pub bucket: Option<&'a str>,
    pub key: Option<&'a str>,
    /// Decoded query parameters. A `None` value is sent and signed without `=`.
    pub query: &'a [(String, Option<String>)],
    pub headers: &'a [Header],
    /// Extra header names the caller wants signed, in any case.
    pub additional_headers: &'a [String],
    pub datetime: OffsetDateTime,
}

/// Result of signing. The canonical strings are kept for tests only and are
/// never logged by the SDK.
pub(crate) struct Signed {
    pub authorization: String,
    #[cfg(test)]
    pub x_oss_date: String,
    #[cfg(test)]
    pub canonical_request: String,
    #[cfg(test)]
    pub string_to_sign: String,
}

fn default_signed(name: &str) -> bool {
    name.starts_with("x-oss-") || name == "content-type" || name == "content-md5"
}

fn canonical_query(query: &[(String, Option<String>)]) -> String {
    crate::encoding::query_string(query)
}

fn additional_header_names(input: &SigningInput<'_>) -> Vec<String> {
    let mut names: Vec<String> = input
        .additional_headers
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .filter(|name| !default_signed(name))
        .filter(|name| {
            input
                .headers
                .iter()
                .any(|header| header.name.eq_ignore_ascii_case(name))
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

fn canonical_request(input: &SigningInput<'_>, additional: &[String]) -> String {
    // OSS signs `/{bucket}/{key}`, while a virtual-hosted request URL only
    // carries `/{key}`. The bucket prefix below is authoritative. Service-level
    // requests (no bucket) sign the root path `/`.
    let mut path = match input.bucket {
        Some(bucket) => format!("/{bucket}/"),
        None => "/".to_owned(),
    };
    if let Some(key) = input.key {
        path.push_str(key);
    }
    let uri = percent_encode(&path, true);

    let query = canonical_query(input.query);

    let mut signed: Vec<(&str, &str)> = input
        .headers
        .iter()
        .filter(|header| {
            default_signed(&header.name.to_ascii_lowercase())
                || additional
                    .iter()
                    .any(|name| header.name.eq_ignore_ascii_case(name))
        })
        .map(|header| (header.name.as_str(), header.value.trim()))
        .collect();
    signed.sort_by_key(|(name, _)| name.to_ascii_lowercase());
    let mut headers = String::new();
    for (name, value) in signed {
        headers.push_str(&name.to_ascii_lowercase());
        headers.push(':');
        headers.push_str(value);
        headers.push('\n');
    }

    format!(
        "{}\n{}\n{}\n{}\n{}\nUNSIGNED-PAYLOAD",
        input.method,
        uri,
        query,
        headers,
        additional.join(";")
    )
}

pub(crate) fn format_oss_date(datetime: OffsetDateTime) -> String {
    let datetime = datetime.to_offset(UtcOffset::UTC);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        datetime.year(),
        datetime.month() as u8,
        datetime.day(),
        datetime.hour(),
        datetime.minute(),
        datetime.second()
    )
}

pub(crate) fn format_http_date(datetime: OffsetDateTime) -> String {
    let seconds = datetime.unix_timestamp();
    let system_time = if seconds >= 0 {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds as u64)
    } else {
        std::time::UNIX_EPOCH - std::time::Duration::from_secs((-seconds) as u64)
    };
    httpdate::fmt_http_date(system_time)
}

pub(crate) fn sign(input: SigningInput<'_>, access_key_id: &str, secret: &str) -> Signed {
    let x_oss_date = format_oss_date(input.datetime);
    let date = &x_oss_date[..8];
    let scope = format!("{}/{}/oss/{}", date, input.region, TERMINATOR);

    let additional = additional_header_names(&input);
    let canonical = canonical_request(&input, &additional);
    let canonical_hash = hex(&Sha256::digest(canonical.as_bytes()));
    let string_to_sign = format!("{ALGORITHM}\n{x_oss_date}\n{scope}\n{canonical_hash}");

    let mut mac =
        Hmac::<Sha256>::new_from_slice(format!("{SIGNING_KEY_PREFIX}{secret}").as_bytes())
            .expect("HMAC accepts keys of any size");
    mac.update(date.as_bytes());
    let date_key = mac.finalize().into_bytes();

    let mut mac = Hmac::<Sha256>::new_from_slice(&date_key).expect("HMAC accepts keys of any size");
    mac.update(input.region.as_bytes());
    let region_key = mac.finalize().into_bytes();

    let mut mac =
        Hmac::<Sha256>::new_from_slice(&region_key).expect("HMAC accepts keys of any size");
    mac.update(b"oss");
    let service_key = mac.finalize().into_bytes();

    let mut mac =
        Hmac::<Sha256>::new_from_slice(&service_key).expect("HMAC accepts keys of any size");
    mac.update(TERMINATOR.as_bytes());
    let signing_key = mac.finalize().into_bytes();

    let mut mac =
        Hmac::<Sha256>::new_from_slice(&signing_key).expect("HMAC accepts keys of any size");
    mac.update(string_to_sign.as_bytes());
    let signature = hex(&mac.finalize().into_bytes());

    let mut authorization = format!("{ALGORITHM} Credential={access_key_id}/{scope}");
    if !additional.is_empty() {
        authorization.push_str(",AdditionalHeaders=");
        authorization.push_str(&additional.join(";"));
    }
    authorization.push_str(",Signature=");
    authorization.push_str(&signature);

    Signed {
        authorization,
        #[cfg(test)]
        x_oss_date,
        #[cfg(test)]
        canonical_request: canonical,
        #[cfg(test)]
        string_to_sign,
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn headers(pairs: &[(&str, &str)]) -> Vec<Header> {
        pairs
            .iter()
            .map(|(name, value)| Header {
                name: (*name).to_owned(),
                value: (*value).to_owned(),
            })
            .collect()
    }

    /// Official published vector: aliyun/alibabacloud-oss-go-sdk-v2
    /// `oss/signer/signer_test.go`, `TestV4AuthHeader` case 1.
    #[test]
    fn official_go_sdk_basic_vector() {
        let query = vec![
            ("param1".to_owned(), Some("value1".to_owned())),
            ("+param1".to_owned(), Some("value3".to_owned())),
            ("|param1".to_owned(), Some("value4".to_owned())),
            ("+param2".to_owned(), Some(String::new())),
            ("|param2".to_owned(), Some(String::new())),
            ("param2".to_owned(), Some(String::new())),
        ];
        let headers = headers(&[
            ("x-oss-head1", "value"),
            ("abc", "value"),
            ("ZAbc", "value"),
            ("XYZ", "value"),
            ("content-type", "text/plain"),
            ("x-oss-content-sha256", "UNSIGNED-PAYLOAD"),
            ("x-oss-date", "20231216T162057Z"),
        ]);
        let input = SigningInput {
            method: "PUT",
            region: "cn-hangzhou",
            bucket: Some("bucket"),
            key: Some("1234+-/123/1.txt"),
            query: &query,
            headers: &headers,
            additional_headers: &[],
            datetime: datetime!(2023-12-16 16:20:57 UTC),
        };
        let signed = sign(input, "ak", "sk");

        assert_eq!(signed.x_oss_date, "20231216T162057Z");
        assert_eq!(
            signed.authorization,
            "OSS4-HMAC-SHA256 Credential=ak/20231216/cn-hangzhou/oss/aliyun_v4_request,Signature=e21d18daa82167720f9b1047ae7e7f1ce7cb77a31e8203a7d5f4624fa0284afe"
        );
        assert_eq!(
            signed.canonical_request,
            "PUT\n/bucket/1234%2B-/123/1.txt\n%2Bparam1=value3&%2Bparam2&%7Cparam1=value4&%7Cparam2&param1=value1&param2\ncontent-type:text/plain\nx-oss-content-sha256:UNSIGNED-PAYLOAD\nx-oss-date:20231216T162057Z\nx-oss-head1:value\n\n\nUNSIGNED-PAYLOAD"
        );
        assert_eq!(
            signed.string_to_sign,
            "OSS4-HMAC-SHA256\n20231216T162057Z\n20231216/cn-hangzhou/oss/aliyun_v4_request\nf4613657f1b108998e8dbd10a1aa5da621dc2c6e02c9ddec0f163664848704c4"
        );
    }

    /// Official vector with a temporary STS token:
    /// `signer_test.go`, `TestV4AuthHeaderToken`.
    #[test]
    fn official_go_sdk_sts_token_vector() {
        let query = vec![
            ("param1".to_owned(), Some("value1".to_owned())),
            ("+param1".to_owned(), Some("value3".to_owned())),
            ("|param1".to_owned(), Some("value4".to_owned())),
            ("+param2".to_owned(), Some(String::new())),
            ("|param2".to_owned(), Some(String::new())),
            ("param2".to_owned(), Some(String::new())),
        ];
        let headers = headers(&[
            ("x-oss-head1", "value"),
            ("abc", "value"),
            ("ZAbc", "value"),
            ("XYZ", "value"),
            ("content-type", "text/plain"),
            ("x-oss-content-sha256", "UNSIGNED-PAYLOAD"),
            ("x-oss-date", "20231217T034736Z"),
            ("x-oss-security-token", "token"),
        ]);
        let input = SigningInput {
            method: "PUT",
            region: "cn-hangzhou",
            bucket: Some("bucket"),
            key: Some("1234+-/123/1.txt"),
            query: &query,
            headers: &headers,
            additional_headers: &[],
            datetime: datetime!(2023-12-17 03:47:36 UTC),
        };
        let signed = sign(input, "ak", "sk");
        assert_eq!(
            signed.authorization,
            "OSS4-HMAC-SHA256 Credential=ak/20231217/cn-hangzhou/oss/aliyun_v4_request,Signature=b94a3f999cf85bcdc00d332fbd3734ba03e48382c36fa4d5af5df817395bd9ea"
        );
    }

    /// Official vector with additional signed headers:
    /// `signer_test.go`, `TestV4AuthHeaderWithAdditionalHeaders`.
    #[test]
    fn official_go_sdk_additional_headers_vector() {
        let query = vec![
            ("param1".to_owned(), Some("value1".to_owned())),
            ("+param1".to_owned(), Some("value3".to_owned())),
            ("|param1".to_owned(), Some("value4".to_owned())),
            ("+param2".to_owned(), Some(String::new())),
            ("|param2".to_owned(), Some(String::new())),
            ("param2".to_owned(), Some(String::new())),
        ];
        let headers = headers(&[
            ("x-oss-head1", "value"),
            ("abc", "value"),
            ("ZAbc", "value"),
            ("XYZ", "value"),
            ("content-type", "text/plain"),
            ("x-oss-content-sha256", "UNSIGNED-PAYLOAD"),
            ("x-oss-date", "20231216T172512Z"),
        ]);
        let additional = vec!["ZAbc".to_owned(), "abc".to_owned()];
        let input = SigningInput {
            method: "PUT",
            region: "cn-hangzhou",
            bucket: Some("bucket"),
            key: Some("1234+-/123/1.txt"),
            query: &query,
            headers: &headers,
            additional_headers: &additional,
            datetime: datetime!(2023-12-16 17:25:12 UTC),
        };
        let signed = sign(input, "ak", "sk");
        assert_eq!(
            signed.authorization,
            "OSS4-HMAC-SHA256 Credential=ak/20231216/cn-hangzhou/oss/aliyun_v4_request,AdditionalHeaders=abc;zabc,Signature=4a4183c187c07c8947db7620deb0a6b38d9fbdd34187b6dbaccb316fa251212f"
        );
    }

    /// Official documentation vector:
    /// <https://help.aliyun.com/zh/oss/developer-reference/recommend-to-use-signature-version-4>
    ///
    /// The page's printed canonical request hashes to `c46d9639...` as shown,
    /// and this test locks that canonicalization. The page's printed final
    /// signature does not verify against its own printed canonical request with
    /// the documented secret, so it is treated as illustrative and the Go SDK
    /// vectors above are authoritative for the signature step.
    #[test]
    fn official_docs_putobject_canonicalization() {
        let headers = headers(&[
            ("content-disposition", "attachment"),
            ("content-length", "3"),
            ("content-md5", "ICy5YqxZB1uWSwcVLSNLcA=="),
            ("content-type", "text/plain"),
            ("x-oss-content-sha256", "UNSIGNED-PAYLOAD"),
            ("x-oss-date", "20250411T064124Z"),
        ]);
        let additional = vec![
            "content-disposition".to_owned(),
            "content-length".to_owned(),
        ];
        let input = SigningInput {
            method: "PUT",
            region: "cn-hangzhou",
            bucket: Some("examplebucket"),
            key: Some("exampleobject"),
            query: &[],
            headers: &headers,
            additional_headers: &additional,
            datetime: datetime!(2025-04-11 06:41:24 UTC),
        };
        let signed = sign(input, "LTAI", "yourAccessKeySecret");
        assert_eq!(
            signed.canonical_request,
            "PUT\n/examplebucket/exampleobject\n\ncontent-disposition:attachment\ncontent-length:3\ncontent-md5:ICy5YqxZB1uWSwcVLSNLcA==\ncontent-type:text/plain\nx-oss-content-sha256:UNSIGNED-PAYLOAD\nx-oss-date:20250411T064124Z\n\ncontent-disposition;content-length\nUNSIGNED-PAYLOAD"
        );
        assert!(signed
            .string_to_sign
            .ends_with("\nc46d96390bdbc2d739ac9363293ae9d710b14e48081fcb22cd8ad54b63136eca"));
        assert_ne!(
            signed.authorization,
            "OSS4-HMAC-SHA256 Credential=LTAI/20250411/cn-hangzhou/oss/aliyun_v4_request,AdditionalHeaders=content-disposition;content-length,Signature=053edbf550ebd239b32a9cdfd93b0b2b3f2d223083aa61f75e9ac16856d61f23",
            "the docs page signature is illustrative; see test comment"
        );
    }

    #[test]
    fn query_never_uses_plus_for_space() {
        let query = vec![
            ("prefix".to_owned(), Some("a b+c".to_owned())),
            ("marker".to_owned(), None),
        ];
        assert_eq!(canonical_query(&query), "marker&prefix=a%20b%2Bc");
    }

    #[test]
    fn service_level_request_signs_root_path_without_a_bucket() {
        let headers = headers(&[
            ("x-oss-content-sha256", "UNSIGNED-PAYLOAD"),
            ("x-oss-date", "20231216T162057Z"),
        ]);
        let input = SigningInput {
            method: "GET",
            region: "cn-hangzhou",
            bucket: None,
            key: None,
            query: &[],
            headers: &headers,
            additional_headers: &[],
            datetime: datetime!(2023-12-16 16:20:57 UTC),
        };
        let signed = sign(input, "ak", "sk");
        assert_eq!(
            signed.canonical_request,
            "GET\n/\n\nx-oss-content-sha256:UNSIGNED-PAYLOAD\nx-oss-date:20231216T162057Z\n\n\nUNSIGNED-PAYLOAD"
        );
    }

    #[test]
    fn additional_headers_are_lowercased_sorted_and_deduped() {
        let headers = headers(&[
            ("Content-Length", "3"),
            ("X-Custom", "v"),
            ("content-type", "text/plain"),
        ]);
        let additional = vec![
            "X-Custom".to_owned(),
            "content-length".to_owned(),
            "CONTENT-LENGTH".to_owned(),
            "content-type".to_owned(),
            "absent".to_owned(),
        ];
        let input = SigningInput {
            method: "PUT",
            region: "cn-hangzhou",
            bucket: Some("b"),
            key: Some("k"),
            query: &[],
            headers: &headers,
            additional_headers: &additional,
            datetime: datetime!(2024-01-01 00:00:00 UTC),
        };
        assert_eq!(
            additional_header_names(&input),
            vec!["content-length".to_owned(), "x-custom".to_owned()]
        );
    }
}
