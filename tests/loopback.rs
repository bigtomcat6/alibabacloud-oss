//! Integration tests against a loopback HTTP server.
//!
//! These tests assert what actually crosses the socket: request line, headers,
//! signature, and bytes. They use synthetic credentials and never touch a real
//! OSS endpoint.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::StreamExt;
use oss_native_sdk::{
    Client, CompletedPart, CopyObjectMetadata, Credentials, Error, HeadObjectResponse, ObjectAcl,
    ObjectTag, ObjectVersionEntry, RestoreOutcome, RestoreState, StorageClass, VersioningStatus,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const AK: &str = "test-access-key-id";
const SK: &str = "test-secret";

#[derive(Clone, Debug)]
struct Recorded {
    request_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Recorded {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn method(&self) -> &str {
        self.request_line.split(' ').next().unwrap_or_default()
    }

    fn path(&self) -> &str {
        self.request_line.split(' ').nth(1).unwrap_or_default()
    }

    fn authorization(&self) -> &str {
        self.header("authorization").unwrap_or_default()
    }
}

struct Mock {
    client: Client,
    requests: Arc<Mutex<Vec<Recorded>>>,
}

async fn mock(responses: Vec<String>) -> Mock {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);

    tokio::spawn(async move {
        for response in responses {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = read_request(&mut socket).await;
            recorded.lock().unwrap().push(request);
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
        }
    });

    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, SK))
        .connect_timeout(std::time::Duration::from_secs(2))
        .read_timeout(std::time::Duration::from_secs(2))
        .build()
        .unwrap();

    Mock { client, requests }
}

async fn read_request(socket: &mut tokio::net::TcpStream) -> Recorded {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let read = socket.read(&mut chunk).await.unwrap();
        if read == 0 {
            panic!("connection closed before headers completed");
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = find(&buffer, b"\r\n\r\n") {
            break position + 4;
        }
    };

    let head = String::from_utf8(buffer[..header_end].to_vec()).unwrap();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_owned();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').expect("header line");
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse().unwrap();
        }
        if name.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked") {
            chunked = true;
        }
        headers.push((name.to_owned(), value.to_owned()));
    }

    if chunked {
        // Simple chunked reader for streaming upload tests.
        let mut body = Vec::new();
        let mut buffer = buffer[header_end..].to_vec();
        loop {
            let line_end = loop {
                if let Some(position) = find(&buffer, b"\r\n") {
                    break position;
                }
                let read = socket.read(&mut chunk).await.unwrap();
                assert!(read > 0, "chunked stream ended early");
                buffer.extend_from_slice(&chunk[..read]);
            };
            let size_line = String::from_utf8(buffer[..line_end].to_vec()).unwrap();
            let size = usize::from_str_radix(size_line.trim(), 16).unwrap();
            buffer.drain(..line_end + 2);
            while buffer.len() < size + 2 {
                let read = socket.read(&mut chunk).await.unwrap();
                assert!(read > 0, "chunked body ended early");
                buffer.extend_from_slice(&chunk[..read]);
            }
            if size == 0 {
                break;
            }
            body.extend_from_slice(&buffer[..size]);
            buffer.drain(..size + 2);
        }
        Recorded {
            request_line,
            headers,
            body,
        }
    } else {
        while buffer.len() < header_end + content_length {
            let read = socket.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        Recorded {
            request_line,
            headers,
            body: buffer[header_end..header_end + content_length].to_vec(),
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn response(status: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str(&format!("content-length: {}\r\n", body.len()));
    out.push_str("connection: close\r\n\r\n");
    out.push_str(body);
    out
}

fn ok(headers: &[(&str, &str)], body: &str) -> String {
    response("200 OK", headers, body)
}

#[tokio::test]
async fn put_object_transmits_exact_bytes_and_v4_signature() {
    let server = mock(vec![ok(
        &[
            ("etag", "\"D41D8CD98F00B204E9800998ECF8427E\""),
            ("x-oss-storage-class", "Standard"),
            ("x-oss-hash-crc64ecma", "123456789"),
            ("x-oss-request-id", "req-1"),
        ],
        "",
    )])
    .await;

    let result = server
        .client
        .put_object(
            "test-bucket",
            "dir/a b+c%/对.txt",
            Bytes::from_static(b"hello oss"),
        )
        .content_type("text/plain")
        .metadata(BTreeMap::from([("sha256".into(), "abc".into())]))
        .send()
        .await
        .unwrap();

    assert_eq!(
        result.etag.unwrap().as_str(),
        "\"D41D8CD98F00B204E9800998ECF8427E\""
    );
    assert_eq!(result.crc64, Some(123456789));
    assert_eq!(result.storage_class, Some(StorageClass::Standard));
    assert_eq!(result.diagnostics.request_id.as_deref(), Some("req-1"));

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];

    // Actual wire path: raw key accepted, space/plus percent-encoded with
    // uppercase hex, slashes preserved, and no query string.
    assert_eq!(request.method(), "PUT");
    assert_eq!(
        request.path(),
        "/test-bucket/dir/a%20b%2Bc%25/%E5%AF%B9.txt"
    );
    assert_eq!(request.body, b"hello oss");
    assert_eq!(request.header("content-length"), Some("9"));
    assert_eq!(request.header("content-type"), Some("text/plain"));
    assert_eq!(request.header("x-oss-meta-sha256"), Some("abc"));
    // Safe default: forbid overwriting an existing key.
    assert_eq!(request.header("x-oss-forbid-overwrite"), Some("true"));

    let authorization = request.authorization();
    assert!(authorization.starts_with("OSS4-HMAC-SHA256 Credential=test-access-key-id/"));
    assert!(authorization.contains("/cn-hangzhou/oss/aliyun_v4_request"));
    // The body length is a signed additional header.
    assert!(authorization.contains("AdditionalHeaders=content-length"));
    assert!(authorization.contains(",Signature="));
    assert!(!authorization.contains(SK));

    // Canonical URI is authoritative and includes the bucket even though the
    // loopback request is path-style.
    let signed = sign_for(request);
    assert!(signed
        .canonical_request
        .contains("/test-bucket/dir/a%20b%2Bc%25/%E5%AF%B9.txt"));
    assert!(signed.canonical_request.contains("content-length:9\n"));
    assert!(signed.canonical_request.contains("x-oss-meta-sha256:abc\n"));
    assert_eq!(signed.authorization, authorization);
}

/// Recompute the expected signature from what was transmitted, using an
/// independent implementation of the OSS V4 rules.
fn sign_for(request: &Recorded) -> SignedExpectation {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};

    // OSS always signs x-oss-*, content-type and content-md5; content-length
    // is signed only because the SDK lists it as an additional header.
    let mut pairs: Vec<(String, String)> = request
        .headers
        .iter()
        .filter(|(name, _)| {
            name.starts_with("x-oss-")
                || name.eq_ignore_ascii_case("content-type")
                || name.eq_ignore_ascii_case("content-md5")
        })
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .collect();
    if let Some(value) = request.header("content-length") {
        pairs.push(("content-length".to_owned(), value.to_owned()));
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut header_lines = String::new();
    for (name, value) in &pairs {
        header_lines.push_str(name);
        header_lines.push(':');
        header_lines.push_str(value);
        header_lines.push('\n');
    }
    let additional = ["content-length"];

    let canonical_request = format!(
        "PUT\n/test-bucket/dir/a%20b%2Bc%25/%E5%AF%B9.txt\n\n{}\n{}\nUNSIGNED-PAYLOAD",
        header_lines,
        additional.join(";")
    );

    let x_oss_date = request.header("x-oss-date").unwrap();
    let date = &x_oss_date[..8];
    let scope = format!("{date}/cn-hangzhou/oss/aliyun_v4_request");
    let payload_hash = hex(&Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("OSS4-HMAC-SHA256\n{x_oss_date}\n{scope}\n{payload_hash}");
    let signing_key = {
        let mut mac = Hmac::<Sha256>::new_from_slice(format!("aliyun_v4{SK}").as_bytes()).unwrap();
        mac.update(date.as_bytes());
        let date_key = mac.finalize().into_bytes();
        let mut mac = Hmac::<Sha256>::new_from_slice(&date_key).unwrap();
        mac.update(b"cn-hangzhou");
        let region_key = mac.finalize().into_bytes();
        let mut mac = Hmac::<Sha256>::new_from_slice(&region_key).unwrap();
        mac.update(b"oss");
        let service_key = mac.finalize().into_bytes();
        let mut mac = Hmac::<Sha256>::new_from_slice(&service_key).unwrap();
        mac.update(b"aliyun_v4_request");
        mac.finalize().into_bytes()
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(&signing_key).unwrap();
    mac.update(string_to_sign.as_bytes());
    let signature = hex(&mac.finalize().into_bytes());

    let mut authorization = format!("OSS4-HMAC-SHA256 Credential={AK}/{scope}");
    authorization.push_str(",AdditionalHeaders=");
    authorization.push_str(&additional.join(";"));
    authorization.push_str(",Signature=");
    authorization.push_str(&signature);

    SignedExpectation {
        canonical_request,
        authorization,
    }
}

struct SignedExpectation {
    canonical_request: String,
    authorization: String,
}

/// Independently recompute the signature for an arbitrary transmitted request.
///
/// `additional` must list the exact non-default headers the SDK added to
/// `AdditionalHeaders` (for example `content-length`, `range`, `if-match`).
fn sign_with(
    request: &Recorded,
    method: &str,
    canonical_path: &str,
    additional: &[&str],
) -> SignedExpectation {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};

    let path = request.path();
    let query = path.split_once('?').map(|(_, query)| query).unwrap_or("");

    let mut pairs: Vec<(String, String)> = request
        .headers
        .iter()
        .filter(|(name, _)| {
            name.starts_with("x-oss-")
                || name.eq_ignore_ascii_case("content-type")
                || name.eq_ignore_ascii_case("content-md5")
                || additional
                    .iter()
                    .any(|extra| name.eq_ignore_ascii_case(extra))
        })
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut header_lines = String::new();
    for (name, value) in &pairs {
        header_lines.push_str(name);
        header_lines.push(':');
        header_lines.push_str(value);
        header_lines.push('\n');
    }
    let mut additional_headers = additional
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect::<Vec<_>>();
    additional_headers.sort();

    let canonical_request = format!(
        "{method}\n{canonical_path}\n{query}\n{}\n{}\nUNSIGNED-PAYLOAD",
        header_lines,
        additional_headers.join(";")
    );

    let x_oss_date = request.header("x-oss-date").unwrap();
    let date = &x_oss_date[..8];
    let scope = format!("{date}/cn-hangzhou/oss/aliyun_v4_request");
    let payload_hash = hex(&Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("OSS4-HMAC-SHA256\n{x_oss_date}\n{scope}\n{payload_hash}");
    let signing_key = {
        let mut mac = Hmac::<Sha256>::new_from_slice(format!("aliyun_v4{SK}").as_bytes()).unwrap();
        mac.update(date.as_bytes());
        let date_key = mac.finalize().into_bytes();
        let mut mac = Hmac::<Sha256>::new_from_slice(&date_key).unwrap();
        mac.update(b"cn-hangzhou");
        let region_key = mac.finalize().into_bytes();
        let mut mac = Hmac::<Sha256>::new_from_slice(&region_key).unwrap();
        mac.update(b"oss");
        let service_key = mac.finalize().into_bytes();
        let mut mac = Hmac::<Sha256>::new_from_slice(&service_key).unwrap();
        mac.update(b"aliyun_v4_request");
        mac.finalize().into_bytes()
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(&signing_key).unwrap();
    mac.update(string_to_sign.as_bytes());
    let signature = hex(&mac.finalize().into_bytes());

    let mut authorization = format!("OSS4-HMAC-SHA256 Credential={AK}/{scope}");
    if !additional_headers.is_empty() {
        authorization.push_str(",AdditionalHeaders=");
        authorization.push_str(&additional_headers.join(";"));
    }
    authorization.push_str(",Signature=");
    authorization.push_str(&signature);

    SignedExpectation {
        canonical_request,
        authorization,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
async fn overwrite_defaults_to_forbid_and_can_be_allowed_explicitly() {
    let server = mock(vec![
        ok(&[("etag", "\"A\"")], ""),
        ok(&[("etag", "\"B\"")], ""),
        ok(&[("etag", "\"C\"")], ""),
    ])
    .await;

    // Default PutObject.
    server
        .client
        .put_object("test-bucket", "k", Bytes::from_static(b"x"))
        .send()
        .await
        .unwrap();
    // Explicit opt-out.
    server
        .client
        .put_object("test-bucket", "k", Bytes::from_static(b"x"))
        .allow_overwrite()
        .send()
        .await
        .unwrap();
    // Explicit forbid is idempotent.
    server
        .client
        .put_object("test-bucket", "k", Bytes::from_static(b"x"))
        .forbid_overwrite()
        .send()
        .await
        .unwrap();

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests[0].header("x-oss-forbid-overwrite"), Some("true"));
    assert!(requests[1].header("x-oss-forbid-overwrite").is_none());
    assert_eq!(requests[2].header("x-oss-forbid-overwrite"), Some("true"));
}

#[tokio::test]
async fn head_object_parses_metadata_and_storage_class() {
    let server = mock(vec![response(
        "200 OK",
        &[
            ("etag", "\"ABCDEF\""),
            ("content-length", "42"),
            ("content-type", "application/octet-stream"),
            ("x-oss-storage-class", "DeepColdArchive"),
            ("x-oss-meta-sha256", "deadbeef"),
            ("x-oss-meta-MyKey", "MixedValue"),
            ("x-oss-hash-crc64ecma", "18446744073709551615"),
            ("x-oss-object-type", "Normal"),
            ("x-oss-request-id", "head-1"),
        ],
        "",
    )])
    .await;

    let result = server
        .client
        .head_object("test-bucket", "a/../b")
        .send()
        .await;
    // Dot-segment keys are rejected before any request is sent.
    assert!(matches!(result, Err(Error::InvalidInput(_))));
    assert!(server.requests.lock().unwrap().is_empty());

    let result = server
        .client
        .head_object("test-bucket", "cold/object.bin")
        .send()
        .await
        .unwrap();
    assert_eq!(result.content_length, Some(42));
    assert_eq!(result.storage_class, Some(StorageClass::DeepColdArchive));
    assert_eq!(
        result.metadata.get("sha256").map(String::as_str),
        Some("deadbeef")
    );
    // Official OSS metadata semantics: header names are case-insensitive and
    // are normalized to lowercase, while the value bytes are preserved.
    assert_eq!(
        result.metadata.get("mykey").map(String::as_str),
        Some("MixedValue")
    );
    assert!(!result.metadata.contains_key("MyKey"));
    assert_eq!(result.crc64, Some(u64::MAX));
    assert_eq!(result.object_type.as_deref(), Some("Normal"));

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.method(), "HEAD");
    assert_eq!(request.path(), "/test-bucket/cold/object.bin");
    assert!(request.header("content-length").is_none());
    assert!(request
        .authorization()
        .starts_with("OSS4-HMAC-SHA256 Credential="));
}

#[tokio::test]
async fn head_404_without_body_uses_documented_headers() {
    let server = mock(vec![response(
        "404 Not Found",
        &[
            ("x-oss-request-id", "missing-1"),
            ("x-oss-ec", "0016-00000502"),
            ("x-oss-host-id", "oss-cn-hangzhou.aliyuncs.com"),
        ],
        "",
    )])
    .await;

    let error = server
        .client
        .head_object("test-bucket", "missing")
        .send()
        .await
        .unwrap_err();
    let service = error.service().expect("service error");
    assert_eq!(service.http_status, 404);
    assert!(service.is_not_found());
    assert_eq!(service.request_id.as_deref(), Some("missing-1"));
    assert_eq!(service.ec.as_deref(), Some("0016-00000502"));
    assert_eq!(
        service.host_id.as_deref(),
        Some("oss-cn-hangzhou.aliyuncs.com")
    );
    assert!(!error.is_ambiguous_mutation());
}

#[tokio::test]
async fn copy_object_sends_encoded_source_and_conditions() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<CopyObjectResult>
  <ETag>"NEWETAG"</ETag>
  <LastModified>2018-12-28T09:41:56.000Z</LastModified>
</CopyObjectResult>"#;
    let server = mock(vec![ok(
        &[
            ("x-oss-request-id", "copy-1"),
            ("x-oss-copy-source-version-id", "src-v1"),
        ],
        body,
    )])
    .await;

    let result = server
        .client
        .copy_object(
            "test-bucket",
            "dst/object.bin",
            "source-bucket",
            "src/a b+c",
        )
        .source_etag_match(oss_native_sdk::ETag::new("\"SRCETAG\""))
        .storage_class(StorageClass::ColdArchive)
        .metadata(BTreeMap::from([("sha256".into(), "ff".into())]))
        .forbid_overwrite()
        .send()
        .await
        .unwrap();

    assert_eq!(result.etag.unwrap().as_str(), "\"NEWETAG\"");
    assert_eq!(result.source_version_id.as_deref(), Some("src-v1"));
    assert_eq!(
        result.last_modified.as_deref(),
        Some("2018-12-28T09:41:56.000Z")
    );

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.method(), "PUT");
    assert_eq!(request.path(), "/test-bucket/dst/object.bin");
    assert_eq!(
        request.header("x-oss-copy-source"),
        Some("/source-bucket/src/a%20b%2Bc")
    );
    assert_eq!(
        request.header("x-oss-copy-source-if-match"),
        Some("\"SRCETAG\"")
    );
    assert_eq!(request.header("x-oss-storage-class"), Some("ColdArchive"));
    assert_eq!(request.header("x-oss-forbid-overwrite"), Some("true"));
    assert_eq!(request.header("x-oss-metadata-directive"), Some("REPLACE"));
    // x-oss-* headers are always signed even though they are not listed in
    // AdditionalHeaders.
    assert!(!request
        .authorization()
        .contains("AdditionalHeaders=content-length;x-oss-forbid-overwrite"));
}

#[tokio::test]
async fn multipart_resume_flow_lists_parts_and_commits_sorted_unique_parts() {
    let initiate = r#"<?xml version="1.0" encoding="UTF-8"?>
<InitiateMultipartUploadResult>
  <Bucket>test-bucket</Bucket>
  <Key>multi%2Fpart.bin</Key>
  <UploadId> upload-id-1 </UploadId>
  <EncodingType>url</EncodingType>
</InitiateMultipartUploadResult>"#;
    let list = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListPartsResult>
  <Bucket>test-bucket</Bucket>
  <Key>multi%2Fpart.bin</Key>
  <UploadId> upload-id-1 </UploadId>
  <EncodingType>url</EncodingType>
  <PartNumberMarker>0</PartNumberMarker>
  <NextPartNumberMarker>3</NextPartNumberMarker>
  <MaxParts>2</MaxParts>
  <IsTruncated>true</IsTruncated>
  <Part>
    <PartNumber>3</PartNumber>
    <LastModified>2012-02-23T07:01:34.000Z</LastModified>
    <ETag>"ETAG3"</ETag>
    <Size>1024</Size>
  </Part>
  <Part>
    <PartNumber>1</PartNumber>
    <LastModified>2012-02-23T07:01:12.000Z</LastModified>
    <ETag>"ETAG1"</ETag>
    <Size>6291456</Size>
  </Part>
</ListPartsResult>"#;
    let complete = r#"<?xml version="1.0" encoding="UTF-8"?>
<CompleteMultipartUploadResult>
  <Location>https://test-bucket.oss-cn-hangzhou.aliyuncs.com/multi%2Fpart.bin</Location>
  <Bucket>test-bucket</Bucket>
  <Key>multi%2Fpart.bin</Key>
  <EncodingType>url</EncodingType>
  <ETag>"FINALETAG"</ETag>
</CompleteMultipartUploadResult>"#;

    let server = mock(vec![
        ok(&[("x-oss-request-id", "init-1")], initiate),
        ok(&[("x-oss-request-id", "list-1")], list),
        // Two parts are uploaded; the server accepts both.
        response(
            "200 OK",
            &[
                ("etag", "\"ETAG1\""),
                ("x-oss-hash-crc64ecma", "1"),
                ("x-oss-request-id", "part-1"),
            ],
            "",
        ),
        response(
            "200 OK",
            &[
                ("etag", "\"ETAG3\""),
                ("x-oss-hash-crc64ecma", "3"),
                ("x-oss-request-id", "part-3"),
            ],
            "",
        ),
        ok(&[("x-oss-request-id", "complete-1")], complete),
    ])
    .await;

    let initiated = server
        .client
        .initiate_multipart_upload("test-bucket", "multi/part.bin")
        .content_type("application/octet-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(initiated.upload_id, "upload-id-1");
    assert_eq!(initiated.key, "multi/part.bin");

    // Resume: learn what already exists.
    let listed = server
        .client
        .list_parts("test-bucket", "multi/part.bin", &initiated.upload_id)
        .max_parts(2)
        .send()
        .await
        .unwrap();
    assert!(listed.is_truncated);
    assert_eq!(listed.next_part_number_marker, Some(3));
    assert_eq!(
        listed
            .parts
            .iter()
            .map(|part| part.part_number)
            .collect::<Vec<_>>(),
        vec![1, 3]
    );
    assert_eq!(listed.key, "multi/part.bin");
    assert_eq!(listed.upload_id, "upload-id-1");

    server
        .client
        .upload_part(
            "test-bucket",
            "multi/part.bin",
            "upload-id-1",
            1,
            Bytes::from_static(b"a"),
        )
        .send()
        .await
        .unwrap();
    server
        .client
        .upload_part(
            "test-bucket",
            "multi/part.bin",
            "upload-id-1",
            3,
            Bytes::from_static(b"ccc"),
        )
        .send()
        .await
        .unwrap();

    let completed = server
        .client
        .complete_multipart_upload(
            "test-bucket",
            "multi/part.bin",
            "upload-id-1",
            vec![
                CompletedPart::new(1, "\"ETAG1\""),
                CompletedPart::new(3, "\"ETAG3\""),
            ],
        )
        .forbid_overwrite()
        .send()
        .await
        .unwrap();
    assert_eq!(completed.etag.unwrap().as_str(), "\"FINALETAG\"");
    assert_eq!(completed.bucket, "test-bucket");
    assert_eq!(completed.key, "multi/part.bin");

    let requests = server.requests.lock().unwrap();
    let init = &requests[0];
    assert_eq!(init.method(), "POST");
    // Query parameters are sorted by encoded name; both are present.
    assert_eq!(
        init.path(),
        "/test-bucket/multi/part.bin?encoding-type=url&uploads"
    );
    assert_eq!(
        init.header("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(init.body, b"");

    let listed_request = &requests[1];
    assert_eq!(listed_request.method(), "GET");
    let path = listed_request.path();
    assert!(path.starts_with("/test-bucket/multi/part.bin?"));
    assert!(path.contains("encoding-type=url"));
    assert!(path.contains("max-parts=2"));
    assert!(path.contains("uploadId=upload-id-1"));

    let part1 = &requests[2];
    assert_eq!(part1.body, b"a");
    assert!(part1.path().contains("partNumber=1"));
    assert!(part1.path().contains("uploadId=upload-id-1"));

    let complete_request = &requests[4];
    assert_eq!(complete_request.method(), "POST");
    assert!(complete_request.path().contains("uploadId=upload-id-1"));
    assert_eq!(
        complete_request.header("x-oss-forbid-overwrite"),
        Some("true")
    );
    assert_eq!(
        String::from_utf8(complete_request.body.clone()).unwrap(),
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"ETAG1\"</ETag></Part><Part><PartNumber>3</PartNumber><ETag>\"ETAG3\"</ETag></Part></CompleteMultipartUpload>"
    );
}

#[tokio::test]
async fn complete_rejects_unsorted_or_duplicate_parts_before_sending() {
    let server = mock(vec![ok(&[], "")]).await;
    let error = server
        .client
        .complete_multipart_upload(
            "test-bucket",
            "k",
            "upload-id-1",
            vec![
                CompletedPart::new(2, "\"B\""),
                CompletedPart::new(1, "\"A\""),
            ],
        )
        .send()
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidInput(_)));
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn complete_receipt_without_bucket_or_key_is_outcome_unknown() {
    for (case, status, http_status, destination) in [
        ("ETag only", "200 OK", 200, ""),
        ("missing Bucket", "200 OK", 200, "<Key>multi/part.bin</Key>"),
        (
            "missing Key",
            "201 Created",
            201,
            "<Bucket>test-bucket</Bucket>",
        ),
        (
            "empty Bucket",
            "200 OK",
            200,
            "<Bucket/><Key>multi/part.bin</Key>",
        ),
        (
            "empty Key",
            "200 OK",
            200,
            "<Bucket>test-bucket</Bucket><Key></Key>",
        ),
    ] {
        let body = format!(
            r#"<CompleteMultipartUploadResult>{destination}<ETag>"FINALETAG"</ETag></CompleteMultipartUploadResult>"#
        );
        let server = mock(vec![response(
            status,
            &[("x-oss-request-id", "receipt-1")],
            &body,
        )])
        .await;
        let result = server
            .client
            .complete_multipart_upload(
                "test-bucket",
                "multi/part.bin",
                "upload-id-1",
                vec![CompletedPart::new(1, "\"ETAG1\"")],
            )
            .send()
            .await;

        let error = result.expect_err(case);
        let unknown = error
            .unknown()
            .expect("ambiguous receipt, not local rejection");
        assert_eq!(
            unknown.operation,
            oss_native_sdk::Operation::CompleteMultipartUpload,
            "{case}"
        );
        assert_eq!(
            unknown.phase,
            oss_native_sdk::UnknownPhase::Decode,
            "{case}"
        );
        assert_eq!(unknown.http_status, Some(http_status), "{case}");
        assert_eq!(
            unknown.diagnostics.request_id.as_deref(),
            Some("receipt-1"),
            "{case}"
        );
        assert!(unknown.may_have_applied, "{case}");
        assert_eq!(server.requests.lock().unwrap().len(), 1, "{case}");
    }
}

#[tokio::test]
async fn complete_receipt_preserves_exact_key() {
    for (encoding_type, xml_key) in [
        ("<EncodingType>url</EncodingType>", "%20%2B%252F%20"),
        ("", " +%2F "),
    ] {
        let body = format!(
            r#"<CompleteMultipartUploadResult xmlns="http://doc.oss-cn-hangzhou.aliyuncs.com">{encoding_type}<Location>https://test-bucket.oss-cn-hangzhou.aliyuncs.com/%20%2B%252F%20</Location><Bucket>test-bucket</Bucket><Key>{xml_key}</Key><ETag>"FINALETAG"</ETag></CompleteMultipartUploadResult>"#
        );
        let server = mock(vec![ok(&[], &body)]).await;
        let receipt = server
            .client
            .complete_multipart_upload(
                "test-bucket",
                " +%2F ",
                "upload-id-1",
                vec![CompletedPart::new(1, "\"ETAG1\"")],
            )
            .send()
            .await
            .unwrap();
        assert_eq!(receipt.key, " +%2F ");
    }
}

#[tokio::test]
async fn complete_200_error_document_is_a_service_error_and_ambiguous() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>InternalError</Code>
  <Message>We encountered an internal error.</Message>
  <RequestId>req-200-error</RequestId>
  <HostId>test-bucket.oss-cn-hangzhou.aliyuncs.com</HostId>
  <EC>0015-00000101</EC>
  <RecommendDoc>https://example.invalid/doc</RecommendDoc>
</Error>"#;
    let server = mock(vec![ok(&[("x-oss-request-id", "req-200-error")], body)]).await;

    let error = server
        .client
        .complete_multipart_upload(
            "test-bucket",
            "multi/part.bin",
            "upload-id-1",
            vec![CompletedPart::new(1, "\"ETAG1\"")],
        )
        .send()
        .await
        .unwrap_err();

    let service = error.service().expect("service error");
    assert_eq!(service.http_status, 200);
    assert_eq!(service.code.as_deref(), Some("InternalError"));
    assert_eq!(service.request_id.as_deref(), Some("req-200-error"));
    assert_eq!(service.ec.as_deref(), Some("0015-00000101"));
    assert_eq!(
        service.recommend_doc.as_deref(),
        Some("https://example.invalid/doc")
    );
    assert!(
        error.is_ambiguous_mutation(),
        "OSS may still complete the commit"
    );
}

#[tokio::test]
async fn put_409_file_already_exists_is_classified() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>FileAlreadyExists</Code>
  <Message>The object you specified already exists and cannot be overwritten.</Message>
  <RequestId>conflict-1</RequestId>
  <EC>0002-00000002</EC>
</Error>"#;
    let server = mock(vec![response(
        "409 Conflict",
        &[("x-oss-request-id", "conflict-1")],
        body,
    )])
    .await;

    let error = server
        .client
        .put_object("test-bucket", "exists", Bytes::from_static(b"x"))
        .forbid_overwrite()
        .send()
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert!(service.is_already_exists());
    assert_eq!(service.http_status, 409);
    assert_eq!(service.request_id.as_deref(), Some("conflict-1"));
    assert_eq!(service.ec.as_deref(), Some("0002-00000002"));
    assert!(!error.is_ambiguous_mutation());
}

#[tokio::test]
async fn unknown_error_codes_and_headers_are_preserved_without_raw_body() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>SomeNewErrorCode</Code>
  <Message>request rejected</Message>
  <RequestId>unknown-1</RequestId>
  <EC>0099-12345678</EC>
</Error>"#;
    let server = mock(vec![response("418 I'm a teapot", &[], body)]).await;

    let error = server
        .client
        .put_object("test-bucket", "k", Bytes::from_static(b"x"))
        .send()
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert_eq!(service.http_status, 418);
    assert_eq!(service.code.as_deref(), Some("SomeNewErrorCode"));
    assert_eq!(service.message.as_deref(), Some("request rejected"));
    assert_eq!(service.request_id.as_deref(), Some("unknown-1"));
    assert_eq!(service.ec.as_deref(), Some("0099-12345678"));
    assert!(!service.is_not_found());

    // A HEAD rejection has no body by HTTP rules; the status-level reason is
    // the only message available.
    let server = mock(vec![response(
        "418 I'm a teapot",
        &[("x-oss-ec", "0099-1")],
        "",
    )])
    .await;
    let error = server
        .client
        .head_object("test-bucket", "k")
        .send()
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert_eq!(service.http_status, 418);
    assert!(service.code.is_none());
    assert_eq!(service.ec.as_deref(), Some("0099-1"));
    assert_eq!(service.message.as_deref(), Some("I'm a teapot"));
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let server = mock(vec![response(
        "307 Temporary Redirect",
        &[("location", "http://127.0.0.1:1/elsewhere")],
        "",
    )])
    .await;

    let error = server
        .client
        .put_object("test-bucket", "k", Bytes::from_static(b"x"))
        .send()
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert_eq!(service.http_status, 307);
    assert!(service.is_redirect());
    assert_eq!(
        service.message.as_deref(),
        Some("redirect response was not followed")
    );
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn connection_closed_mid_body_is_ambiguous_and_not_retried() {
    // Send headers claiming more body than we write, then close.
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 4096];
        let _ = socket.read(&mut buffer).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nx-oss-request-id: truncated\r\ncontent-length: 100\r\n\r\nabc",
            )
            .await
            .unwrap();
        socket.shutdown().await.unwrap();
    });

    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, SK))
        .read_timeout(std::time::Duration::from_secs(2))
        .build()
        .unwrap();

    let error = client
        .list_parts("test-bucket", "k", "upload-id")
        .send()
        .await
        .unwrap_err();
    match error {
        Error::OutcomeUnknown(unknown) => {
            assert_eq!(unknown.http_status, Some(200));
            assert_eq!(unknown.diagnostics.request_id.as_deref(), Some("truncated"));
            // ListParts cannot mutate.
            assert!(!unknown.may_have_applied);
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[tokio::test]
async fn get_bucket_versioning_never_enabled_blank_status() {
    // The documented never-enabled response has no Status element.
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<VersioningConfiguration xmlns="http://test-bucket.oss-cn-hangzhou.aliyuncs.com"/>"#;
    let server = mock(vec![ok(&[], body)]).await;

    let result = server
        .client
        .get_bucket_versioning("test-bucket")
        .await
        .unwrap();
    assert_eq!(result.status, VersioningStatus::NeverEnabled);
    assert!(result.raw_status.is_none());

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.method(), "GET");
    // Bucket-scoped signing path is `/bucket/`; the operation itself is the
    // `?versioning` subresource with no `=`.
    assert_eq!(request.path(), "/test-bucket/?versioning");
    assert!(request.authorization().contains("Signature="));
}

#[tokio::test]
async fn get_bucket_versioning_enabled_suspended_and_unknown() {
    let enabled = r#"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"#;
    let suspended =
        r#"<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>"#;
    let unexpected =
        r#"<VersioningConfiguration><Status>SomethingNew</Status></VersioningConfiguration>"#;
    let server = mock(vec![
        ok(&[], enabled),
        ok(&[], suspended),
        ok(&[], unexpected),
    ])
    .await;

    assert_eq!(
        server
            .client
            .get_bucket_versioning("test-bucket")
            .await
            .unwrap()
            .status,
        VersioningStatus::Enabled
    );
    assert_eq!(
        server
            .client
            .get_bucket_versioning("test-bucket")
            .await
            .unwrap()
            .status,
        VersioningStatus::Suspended
    );
    let unknown = server
        .client
        .get_bucket_versioning("test-bucket")
        .await
        .unwrap();
    assert_eq!(unknown.status, VersioningStatus::Unknown);
    assert_eq!(unknown.raw_status.as_deref(), Some("SomethingNew"));
}

#[tokio::test]
async fn aborted_multipart_upload_carries_upload_id() {
    let server = mock(vec![response(
        "204 No Content",
        &[("x-oss-request-id", "abort-1")],
        "",
    )])
    .await;
    let result = server
        .client
        .abort_multipart_upload("test-bucket", "multi/part.bin", "upload-id-1")
        .send()
        .await
        .unwrap();
    assert_eq!(result.diagnostics.request_id.as_deref(), Some("abort-1"));

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests[0].method(), "DELETE");
    assert!(requests[0].path().contains("uploadId=upload-id-1"));
}

#[tokio::test]
async fn streaming_upload_with_known_length_is_signed_and_received() {
    let server = mock(vec![response("200 OK", &[("etag", "\"STREAMED\"")], "")]).await;

    let chunks: Vec<Result<Bytes, std::io::Error>> = vec![
        Ok(Bytes::from_static(b"stream-")),
        Ok(Bytes::from_static(b"body")),
    ];
    let body = oss_native_sdk::UploadBody::stream(11, futures_util::stream::iter(chunks));
    let result = server
        .client
        .put_object("test-bucket", "stream.bin", body)
        .send()
        .await
        .unwrap();
    assert_eq!(result.etag.unwrap().as_str(), "\"STREAMED\"");

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.body, b"stream-body");
    assert_eq!(request.header("content-length"), Some("11"));
    assert!(request
        .authorization()
        .contains("AdditionalHeaders=content-length"));
}

#[tokio::test]
async fn copy_source_with_version_like_chars_is_percent_encoded() {
    let body = r#"<CopyObjectResult><ETag>"E"</ETag><LastModified>2018-12-28T09:41:56.000Z</LastModified></CopyObjectResult>"#;
    let server = mock(vec![ok(&[], body)]).await;
    server
        .client
        .copy_object("test-bucket", "dst", "source-bucket", "a+b c%/d")
        .send()
        .await
        .unwrap();
    let requests = server.requests.lock().unwrap();
    assert_eq!(
        requests[0].header("x-oss-copy-source"),
        Some("/source-bucket/a%2Bb%20c%25/d")
    );
    // No conditions or directives were implied.
    assert!(requests[0].header("x-oss-metadata-directive").is_none());
    assert!(requests[0].header("x-oss-copy-source-if-match").is_none());
    assert!(requests[0].header("x-oss-storage-class").is_none());
    assert!(requests[0].header("content-length").is_some());
}

#[tokio::test]
async fn sts_token_is_signed_and_sent() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        recorded.lock().unwrap().push(request);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .await
            .unwrap();
    });

    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, SK).with_security_token("sts-token-1"))
        .build()
        .unwrap();
    client
        .put_object("test-bucket", "k", Bytes::from_static(b""))
        .send()
        .await
        .unwrap();

    let requests = requests.lock().unwrap();
    assert_eq!(
        requests[0].header("x-oss-security-token"),
        Some("sts-token-1")
    );
    // It is an x-oss-* header, so it participates in the canonical headers but
    // is not listed in AdditionalHeaders.
    assert!(!requests[0]
        .authorization()
        .contains("AdditionalHeaders=content-length;x-oss-security-token"));
}

#[tokio::test]
async fn oversized_success_body_is_not_silently_accepted() {
    // A declared success body above the 4 MiB parse limit is refused instead
    // of being buffered without bound.
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut chunk = [0u8; 4096];
        let _ = socket.read(&mut chunk).await;
        let big = 4 * 1024 * 1024 + 1;
        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {big}\r\n\r\n");
        socket.write_all(head.as_bytes()).await.unwrap();
        let _ = socket.write_all(&vec![b'x'; 4096]).await;
        let _ = socket.shutdown().await;
    });

    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, SK))
        .build()
        .unwrap();
    let error = client
        .get_bucket_versioning("test-bucket")
        .await
        .unwrap_err();
    // A response we refuse to buffer is a local size rejection, not an
    // unknown transport outcome.
    assert!(matches!(error, Error::InvalidInput(_)));

    // HEAD must ignore its Content-Length, which describes the object rather
    // than a response body.
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut chunk = [0u8; 4096];
        let _ = socket.read(&mut chunk).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 99999999999\r\netag: \"BIG\"\r\n\r\n")
            .await
            .unwrap();
        let _ = socket.shutdown().await;
    });
    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, SK))
        .build()
        .unwrap();
    let head = client
        .head_object("test-bucket", "big")
        .send()
        .await
        .unwrap();
    assert_eq!(head.content_length, Some(99_999_999_999));
    assert_eq!(head.etag.unwrap().as_str(), "\"BIG\"");
}

#[tokio::test]
async fn server_disconnect_during_put_is_ambiguous_and_never_retried() {
    // Accept exactly one connection, read the request, then drop the socket
    // without a response. The SDK must report an unknown outcome and must not
    // open a second connection to retry.
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(Mutex::new(0usize));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let accept =
                tokio::time::timeout(std::time::Duration::from_millis(1500), listener.accept())
                    .await;
            let Ok(Ok((mut socket, _))) = accept else {
                return;
            };
            *counter.lock().unwrap() += 1;
            let mut buffer = [0u8; 4096];
            let _ = socket.read(&mut buffer).await;
            drop(socket);
        }
    });

    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, SK))
        .read_timeout(std::time::Duration::from_secs(2))
        .build()
        .unwrap();

    let error = client
        .put_object("test-bucket", "ambiguous", Bytes::from_static(b"payload"))
        .forbid_overwrite()
        .send()
        .await
        .unwrap_err();

    match error {
        Error::OutcomeUnknown(unknown) => {
            assert_eq!(unknown.operation, oss_native_sdk::Operation::PutObject);
            assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Transport);
            assert!(unknown.may_have_applied);
        }
        other => panic!("expected an unknown outcome, got {other}"),
    }

    // Give any (incorrect) retry a chance to appear before asserting.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(*accepted.lock().unwrap(), 1, "SDK must not retry");
}

#[tokio::test]
async fn server_5xx_on_put_is_structured_and_ambiguous() {
    let body = r#"<Error><Code>InternalError</Code><Message>try again</Message><RequestId>r-503</RequestId></Error>"#;
    let server = mock(vec![response("503 Service Unavailable", &[], body)]).await;
    let error = server
        .client
        .put_object("test-bucket", "k", Bytes::from_static(b"x"))
        .send()
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert_eq!(service.http_status, 503);
    assert_eq!(service.code.as_deref(), Some("InternalError"));
    // 5xx on a mutation is conservatively ambiguous.
    assert!(error.is_ambiguous_mutation());

    // Exactly one request was made.
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn server_5xx_on_head_is_not_ambiguous() {
    let server = mock(vec![response("500 Internal Server Error", &[], "")]).await;
    let error = server
        .client
        .head_object("test-bucket", "k")
        .send()
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert_eq!(service.http_status, 500);
    assert!(!error.is_ambiguous_mutation());
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn redirect_on_copy_is_not_followed_and_is_not_ambiguous() {
    let server = mock(vec![response(
        "302 Found",
        &[("location", "https://elsewhere.invalid/")],
        "",
    )])
    .await;
    let error = server
        .client
        .copy_object("test-bucket", "dst", "source-bucket", "src")
        .send()
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert_eq!(service.http_status, 302);
    assert!(service.is_redirect());
    assert!(!error.is_ambiguous_mutation());
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn truncating_error_body_still_yields_a_service_error() {
    // Error bodies are read with a hard bound; a well-formed prefix must still
    // classify the failure rather than becoming an unknown outcome.
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 4096];
        let _ = socket.read(&mut buffer).await;
        let head = "HTTP/1.1 400 Bad Request\r\nx-oss-request-id: big-error\r\ncontent-length: 100000\r\n\r\n";
        socket.write_all(head.as_bytes()).await.unwrap();
        let body = format!(
            "<Error><Code>InvalidArgument</Code><Message>{}</Message></Error>",
            "x".repeat(80_000)
        );
        let _ = socket.write_all(body.as_bytes()).await;
        let _ = socket.shutdown().await;
    });

    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, SK))
        .build()
        .unwrap();
    let error = client
        .put_object("test-bucket", "k", Bytes::from_static(b"x"))
        .send()
        .await
        .unwrap_err();
    let service = error.service().expect("still classified");
    assert_eq!(service.http_status, 400);
    assert_eq!(service.code.as_deref(), Some("InvalidArgument"));
    // The message is bounded, not 80k long.
    assert!(service.message.as_deref().unwrap().len() <= 1024);
}

#[tokio::test]
async fn credentials_and_signing_are_not_echoed_in_errors() {
    let body = r#"<Error><Code>AccessDenied</Code><Message>denied</Message></Error>"#;
    let server = mock(vec![response("403 Forbidden", &[], body)]).await;
    let error = server
        .client
        .put_object("test-bucket", "k", Bytes::from_static(b"x"))
        .send()
        .await
        .unwrap_err();
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(SK));
    assert!(!rendered.contains(AK));
    assert!(!rendered.contains("OSS4-HMAC-SHA256 Credential="));
}

#[tokio::test]
async fn encryption_headers_are_typed_and_sent_explicitly() {
    let body = r#"<CopyObjectResult><ETag>"E"</ETag><LastModified>2018-12-28T09:41:56.000Z</LastModified></CopyObjectResult>"#;
    let server = mock(vec![
        ok(&[], body),
        response(
            "200 OK",
            &[
                ("content-length", "1"),
                ("x-oss-server-side-encryption", "KMS"),
                ("x-oss-server-side-encryption-key-id", "kms-key-1"),
            ],
            "",
        ),
    ])
    .await;

    server
        .client
        .copy_object("test-bucket", "dst", "source-bucket", "src")
        .server_side_encryption(oss_native_sdk::ServerSideEncryption::Kms {
            key_id: Some("kms-key-1".into()),
        })
        .send()
        .await
        .unwrap();

    let head = server
        .client
        .head_object("test-bucket", "dst")
        .send()
        .await
        .unwrap();
    assert_eq!(
        head.server_side_encryption,
        Some(oss_native_sdk::ServerSideEncryption::Kms {
            key_id: Some("kms-key-1".into())
        })
    );

    let requests = server.requests.lock().unwrap();
    assert_eq!(
        requests[0].header("x-oss-server-side-encryption"),
        Some("KMS")
    );
    assert_eq!(
        requests[0].header("x-oss-server-side-encryption-key-id"),
        Some("kms-key-1")
    );
}

#[tokio::test]
async fn no_body_mutating_operations_sign_content_length_zero() {
    // CopyObject and InitiateMultipartUpload carry no body but OSS documents
    // `content-length` as an additional signed header for them.
    let copy_body = r#"<CopyObjectResult><ETag>"E"</ETag><LastModified>2018-12-28T09:41:56.000Z</LastModified></CopyObjectResult>"#;
    let initiate = r#"<InitiateMultipartUploadResult><Bucket>bucket-ok</Bucket><Key>k</Key><UploadId>u-1</UploadId><EncodingType>url</EncodingType></InitiateMultipartUploadResult>"#;
    let server = mock(vec![ok(&[], copy_body), ok(&[], initiate)]).await;

    server
        .client
        .copy_object("bucket-ok", "dst", "bucket-ok", "src")
        .send()
        .await
        .unwrap();
    server
        .client
        .initiate_multipart_upload("bucket-ok", "k")
        .send()
        .await
        .unwrap();

    let requests = server.requests.lock().unwrap();
    for request in requests.iter() {
        assert_eq!(request.header("content-length"), Some("0"));
        assert!(
            request
                .authorization()
                .contains("AdditionalHeaders=content-length"),
            "authorization was {}",
            request.authorization()
        );
    }
    // No chunked encoding, no body bytes.
    assert!(requests[0].body.is_empty());
    assert!(requests[1].body.is_empty());
}

#[tokio::test]
async fn head_error_in_x_oss_err_header_is_decoded() {
    // `HEAD` responses cannot carry a body, so OSS can supply the Error
    // document as base64 in `x-oss-err`.
    let document = b"<Error><Code>NoSuchKey</Code><Message>no such key</Message><RequestId>hdr-1</RequestId></Error>";
    let encoded = base64(document);
    let server = mock(vec![response(
        "404 Not Found",
        &[("x-oss-err", &encoded), ("x-oss-request-id", "hdr-1")],
        "",
    )])
    .await;

    let error = server
        .client
        .head_object("bucket-ok", "missing")
        .send()
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert_eq!(service.http_status, 404);
    assert_eq!(service.code.as_deref(), Some("NoSuchKey"));
    assert_eq!(service.message.as_deref(), Some("no such key"));
    assert!(service.is_not_found());
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 0x03) << 4) | (b[1] >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b[1] & 0x0f) << 2) | (b[2] >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b[2] & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[tokio::test]
async fn list_parts_decodes_url_encoded_key_without_plus_to_space() {
    // `encoding-type=url` is percent encoding: a literal `+` in the key must
    // decode back to `+`, and `%2B` too, never to a space.
    let body = r#"<ListPartsResult>
  <Bucket>bucket-ok</Bucket>
  <Key>dir/a+b%2Bc%20d%25e</Key>
  <UploadId>   </UploadId>
  <EncodingType>url</EncodingType>
  <PartNumberMarker>0</PartNumberMarker>
  <MaxParts>1000</MaxParts>
  <IsTruncated>false</IsTruncated>
</ListPartsResult>"#;
    let server = mock(vec![ok(&[], body)]).await;
    let listed = server
        .client
        .list_parts("bucket-ok", "dir/a+b+c d%e", "u-1")
        .send()
        .await
        .unwrap();
    assert_eq!(listed.key, "dir/a+b+c d%e");
    assert_eq!(listed.upload_id, "u-1"); // Fall back to the requested ID.
}

#[tokio::test]
async fn initiate_multipart_upload_rejects_a_blank_upload_id() {
    let body = "<InitiateMultipartUploadResult><UploadId> \t\n </UploadId></InitiateMultipartUploadResult>";
    let server = mock(vec![ok(&[], body)]).await;
    let error = server
        .client
        .initiate_multipart_upload("bucket-ok", "k")
        .send()
        .await
        .unwrap_err();
    let Error::OutcomeUnknown(unknown) = error else {
        panic!("expected unknown outcome, got {error}");
    };
    assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
    assert!(unknown.may_have_applied);
}

#[tokio::test]
async fn malformed_success_xml_on_copy_is_an_ambiguous_mutation() {
    // HTTP 200 with a body that is neither an OSS Error nor a CopyObjectResult.
    let server = mock(vec![ok(&[], "this is not the XML you are looking for")]).await;
    let error = server
        .client
        .copy_object("bucket-ok", "dst", "bucket-ok", "src")
        .send()
        .await
        .unwrap_err();
    match error {
        Error::OutcomeUnknown(unknown) => {
            assert_eq!(unknown.operation, oss_native_sdk::Operation::CopyObject);
            assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
            assert_eq!(unknown.http_status, Some(200));
            assert!(unknown.may_have_applied);
        }
        other => panic!("expected unknown outcome, got {other}"),
    }
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn complete_409_is_a_definite_rejection_not_ambiguous() {
    // A 409 is a definite refusal: OSS did not produce the object.
    let body = r#"<Error><Code>FileAlreadyExists</Code><Message>exists</Message><RequestId>c-409</RequestId></Error>"#;
    let server = mock(vec![response("409 Conflict", &[], body)]).await;
    let error = server
        .client
        .complete_multipart_upload(
            "bucket-ok",
            "k",
            "upload-1",
            vec![CompletedPart::new(1, "\"E\"")],
        )
        .send()
        .await
        .unwrap_err();
    assert!(error.service().unwrap().is_already_exists());
    assert!(!error.is_ambiguous_mutation());
}

#[tokio::test]
async fn reflected_credentials_are_scrubbed_from_body_and_diagnostic_headers() {
    // A malicious or broken intermediary can echo request headers and
    // credential material back in an error document. The SDK must scrub the
    // known Authorization value, AccessKey ID, secret and STS token before the
    // values are retained in ServiceError fields or rendered by Display/Debug.
    const REFLECTED_SECRET: &str = "synthetic-secret-value-1234567890";
    const REFLECTED_TOKEN: &str = "synthetic-sts-token-1234567890";

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        let authorization = request.authorization().to_owned();
        recorded.lock().unwrap().push(request);

        let message = format!(
            "denied; reflected authorization: {authorization}; id: {AK}; secret: {REFLECTED_SECRET}; token: {REFLECTED_TOKEN}; label: TEST-ACCESS-KEY-ID"
        );
        let body = format!(
            "<Error><Code>AccessDenied</Code><Message>{message}</Message><EC>{REFLECTED_SECRET}</EC><HostId>{REFLECTED_TOKEN}</HostId><RecommendDoc>https://example.test/?token={REFLECTED_TOKEN}</RecommendDoc></Error>"
        );
        let request_id = format!("rid-{AK}");
        let response = response(
            "403 Forbidden",
            &[
                ("x-oss-request-id", request_id.as_str()),
                ("x-oss-ec", REFLECTED_SECRET),
                ("x-oss-host-id", REFLECTED_TOKEN),
            ],
            &body,
        );
        socket.write_all(response.as_bytes()).await.unwrap();
    });

    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, REFLECTED_SECRET).with_security_token(REFLECTED_TOKEN))
        .build()
        .unwrap();
    let error = client
        .put_object("bucket-ok", "k", Bytes::from_static(b"x"))
        .send()
        .await
        .unwrap_err();

    let service = error.service().expect("service error");
    assert_eq!(service.http_status, 403);
    assert!(service.is_code("AccessDenied"));
    assert!(!error.is_ambiguous_mutation());
    assert_eq!(service.request_id.as_deref(), Some("rid-<redacted>"));
    assert_eq!(
        service.message.as_deref(),
        Some("denied; reflected authorization: <redacted>; id: <redacted>; secret: <redacted>; token: <redacted>; label: TEST-ACCESS-KEY-ID")
    );
    let fields = [
        service.code.as_deref(),
        service.message.as_deref(),
        service.request_id.as_deref(),
        service.host_id.as_deref(),
        service.ec.as_deref(),
        service.recommend_doc.as_deref(),
    ];
    for field in fields.into_iter().flatten() {
        assert!(
            !field.contains(REFLECTED_SECRET),
            "access secret leaked in {field:?}"
        );
        assert!(
            !field.contains(REFLECTED_TOKEN),
            "STS token leaked in {field:?}"
        );
        assert!(!field.contains(AK), "access key id leaked in {field:?}");
    }
    let rendered = format!("{error} {error:?} {service:?}");
    assert!(!rendered.contains(REFLECTED_SECRET));
    assert!(!rendered.contains(REFLECTED_TOKEN));
    assert!(!rendered.contains(AK));
    assert!(!rendered.contains("Signature="));

    // The complete Authorization value that actually crossed the socket must
    // never be retained or rendered.
    let authorization = requests.lock().unwrap()[0].authorization().to_owned();
    assert!(!authorization.is_empty());
    assert!(!rendered.contains(&authorization));
    assert!(service.message.as_deref().unwrap().contains("<redacted>"));
}

#[tokio::test]
async fn reflected_credentials_in_x_oss_err_header_are_scrubbed() {
    // HEAD responses cannot carry a body, so OSS can return the Error document
    // base64-encoded in `x-oss-err`. That fallback must be scrubbed too.
    const REFLECTED_SECRET: &str = "synthetic-header-secret-1234567890";
    const REFLECTED_TOKEN: &str = "synthetic-header-token-1234567890";

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        let authorization = request.authorization().to_owned();
        let document = format!(
            "<Error><Code>AccessDenied</Code><Message>echo {authorization} secret {REFLECTED_SECRET} token {REFLECTED_TOKEN}</Message><RequestId>{REFLECTED_TOKEN}</RequestId></Error>"
        );
        let encoded = base64(document.as_bytes());
        let response = response(
            "404 Not Found",
            &[
                ("x-oss-err", encoded.as_str()),
                ("x-oss-request-id", REFLECTED_TOKEN),
                ("x-oss-ec", REFLECTED_SECRET),
                ("x-oss-host-id", REFLECTED_TOKEN),
            ],
            "",
        );
        socket.write_all(response.as_bytes()).await.unwrap();
    });

    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, REFLECTED_SECRET).with_security_token(REFLECTED_TOKEN))
        .build()
        .unwrap();
    let error = client
        .head_object("bucket-ok", "missing")
        .send()
        .await
        .unwrap_err();
    let service = error.service().expect("service error");
    assert_eq!(service.code.as_deref(), Some("AccessDenied"));
    let rendered = format!("{error} {error:?} {service:?}");
    assert!(!rendered.contains(REFLECTED_SECRET));
    assert!(!rendered.contains(REFLECTED_TOKEN));
    assert!(!rendered.contains(AK));
    assert!(!rendered.contains("Signature="));
    assert!(service.message.as_deref().unwrap().contains("<redacted>"));
}

#[tokio::test]
async fn reflected_credentials_in_retained_diagnostics_are_scrubbed() {
    // OutcomeUnknown retains diagnostics. Values copied from response headers
    // must be scrubbed before they are kept, not only when they happen to be
    // rendered by a ServiceError.
    const REFLECTED_SECRET: &str = "synthetic-diagnostic-secret-1234567890";
    const REFLECTED_TOKEN: &str = "synthetic-diagnostic-token-1234567890";

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = read_request(&mut socket).await;
        let response = response(
            "200 OK",
            &[
                ("x-oss-request-id", REFLECTED_TOKEN),
                ("x-oss-id-2", REFLECTED_SECRET),
                ("x-oss-host-id", REFLECTED_TOKEN),
                ("x-oss-ec", REFLECTED_SECRET),
            ],
            "this is not the XML you are looking for",
        );
        socket.write_all(response.as_bytes()).await.unwrap();
    });

    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, REFLECTED_SECRET).with_security_token(REFLECTED_TOKEN))
        .build()
        .unwrap();
    let error = client
        .copy_object("bucket-ok", "dst", "bucket-ok", "src")
        .send()
        .await
        .unwrap_err();
    let unknown = error.unknown().expect("malformed success body");
    assert_eq!(unknown.http_status, Some(200));
    assert!(unknown.may_have_applied);
    let diagnostics = &unknown.diagnostics;
    let fields = [
        diagnostics.request_id.as_deref(),
        diagnostics.id_2.as_deref(),
        diagnostics.host_id.as_deref(),
        diagnostics.ec.as_deref(),
    ];
    for field in fields.into_iter().flatten() {
        assert!(
            !field.contains(REFLECTED_SECRET),
            "secret leaked in {field:?}"
        );
        assert!(
            !field.contains(REFLECTED_TOKEN),
            "token leaked in {field:?}"
        );
    }
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(REFLECTED_SECRET));
    assert!(!rendered.contains(REFLECTED_TOKEN));
}

#[tokio::test]
async fn oversized_declared_success_body_on_mutation_is_an_ambiguous_unknown() {
    // A 200 response to a mutation means the write may already have happened.
    // Refusing the oversized success body must not be reported as InvalidInput
    // ("nothing was sent"), and the SDK must not replay the request.
    let server = mock(vec![
        "HTTP/1.1 200 OK\r\nx-oss-request-id: oversized-mutation\r\ncontent-length: 4194305\r\nconnection: close\r\n\r\n"
            .to_owned(),
    ])
    .await;

    let error = server
        .client
        .put_object("bucket-ok", "k", Bytes::from_static(b"x"))
        .send()
        .await
        .unwrap_err();
    let unknown = error
        .unknown()
        .expect("oversized success on a mutation must be OutcomeUnknown");
    assert_eq!(unknown.operation, oss_native_sdk::Operation::PutObject);
    assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
    assert_eq!(unknown.http_status, Some(200));
    assert_eq!(
        unknown.diagnostics.request_id.as_deref(),
        Some("oversized-mutation")
    );
    assert!(unknown.may_have_applied);
    assert!(error.is_ambiguous_mutation());
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn streamed_oversized_success_body_on_mutation_is_an_ambiguous_unknown() {
    // Hit the bounded-read path rather than the declared Content-Length
    // pre-check: send the body with chunked transfer encoding so no length is
    // declared, and stream one byte more than the limit.
    const LIMIT: usize = 4 * 1024 * 1024;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        recorded.lock().unwrap().push(request);
        let head = "HTTP/1.1 200 OK\r\nx-oss-request-id: streamed-oversized\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n";
        socket.write_all(head.as_bytes()).await.unwrap();
        let chunk = vec![b'x'; 64 * 1024];
        let mut remaining = LIMIT + 1;
        while remaining > 0 {
            let size = remaining.min(chunk.len());
            let prefix = format!("{size:X}\r\n");
            if socket.write_all(prefix.as_bytes()).await.is_err() {
                break;
            }
            if socket.write_all(&chunk[..size]).await.is_err() {
                break;
            }
            if socket.write_all(b"\r\n").await.is_err() {
                break;
            }
            remaining -= size;
        }
        let _ = socket.write_all(b"0\r\n\r\n").await;
        let _ = socket.shutdown().await;
    });

    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, SK))
        .build()
        .unwrap();
    let error = client
        .put_object("bucket-ok", "k", Bytes::from_static(b"x"))
        .send()
        .await
        .unwrap_err();
    let unknown = error
        .unknown()
        .expect("streamed oversized success on a mutation must be OutcomeUnknown");
    assert_eq!(unknown.operation, oss_native_sdk::Operation::PutObject);
    assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
    assert_eq!(unknown.http_status, Some(200));
    assert_eq!(
        unknown.diagnostics.request_id.as_deref(),
        Some("streamed-oversized")
    );
    assert!(unknown.may_have_applied);
    assert_eq!(requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn get_bucket_versioning_requires_the_documented_document_shape() {
    // An absent Status is never-enabled only when the rest of the document has
    // the documented shape. An unexpected child or root text must not be read
    // as "never enabled", because that would make x-oss-forbid-overwrite look
    // safe.
    let empty_status = r#"<VersioningConfiguration><Status></Status></VersioningConfiguration>"#;
    let unexpected_child = r#"<VersioningConfiguration><Status>Enabled</Status><Unexpected>value</Unexpected></VersioningConfiguration>"#;
    let unexpected_child_without_status =
        r#"<VersioningConfiguration><Unexpected>value</Unexpected></VersioningConfiguration>"#;
    let duplicate_status = r#"<VersioningConfiguration><Status>Enabled</Status><Status>Suspended</Status></VersioningConfiguration>"#;
    let prefixed = r#"<oss:VersioningConfiguration xmlns:oss="http://example.test/"><oss:Status>Suspended</oss:Status></oss:VersioningConfiguration>"#;
    let root_text = r#"<VersioningConfiguration>garbage</VersioningConfiguration>"#;
    let server = mock(vec![
        ok(&[], empty_status),
        ok(&[], unexpected_child),
        ok(&[], unexpected_child_without_status),
        ok(&[], duplicate_status),
        ok(&[], root_text),
        ok(&[], prefixed),
    ])
    .await;

    let empty = server
        .client
        .get_bucket_versioning("bucket-ok")
        .await
        .unwrap();
    assert_eq!(empty.status, VersioningStatus::NeverEnabled);

    let unexpected = server
        .client
        .get_bucket_versioning("bucket-ok")
        .await
        .unwrap();
    assert_eq!(unexpected.status, VersioningStatus::Unknown);
    assert_eq!(unexpected.raw_status.as_deref(), Some("Enabled"));

    let unexpected_without_status = server
        .client
        .get_bucket_versioning("bucket-ok")
        .await
        .unwrap();
    assert_eq!(unexpected_without_status.status, VersioningStatus::Unknown);
    assert!(unexpected_without_status.raw_status.is_none());

    let duplicate = server
        .client
        .get_bucket_versioning("bucket-ok")
        .await
        .unwrap();
    assert_eq!(duplicate.status, VersioningStatus::Unknown);

    let root_text = server
        .client
        .get_bucket_versioning("bucket-ok")
        .await
        .unwrap();
    assert_eq!(root_text.status, VersioningStatus::Unknown);

    let prefixed = server
        .client
        .get_bucket_versioning("bucket-ok")
        .await
        .unwrap();
    assert_eq!(prefixed.status, VersioningStatus::Suspended);
}

#[tokio::test]
async fn list_parts_body_loss_is_unknown_but_not_a_mutation() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut chunk = [0u8; 4096];
        let _ = socket.read(&mut chunk).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 500\r\n\r\n<ListPartsRes")
            .await
            .unwrap();
        let _ = socket.shutdown().await;
    });
    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, SK))
        .build()
        .unwrap();
    let error = client
        .list_parts("bucket-ok", "k", "upload-1")
        .send()
        .await
        .unwrap_err();
    let unknown = error.unknown().expect("unknown outcome");
    assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Body);
    assert!(!unknown.may_have_applied);
    assert!(!error.is_ambiguous_mutation());
}

// ---------------------------------------------------------------------------
// Task 1 additions: browser operations (list/get/delete/restore).
// All requests are loopback-only with synthetic credentials.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_buckets_sends_prefix_marker_max_keys_and_parses_fields() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Prefix>my</Prefix>
  <Marker>test-bucket</Marker>
  <MaxKeys>2</MaxKeys>
  <IsTruncated>true</IsTruncated>
  <NextMarker>mybucket10</NextMarker>
  <Owner>
    <ID>owner-id</ID>
    <DisplayName>owner-name</DisplayName>
  </Owner>
  <Buckets>
    <Bucket>
      <CreationDate>2014-05-14T11:18:32.000Z</CreationDate>
      <ExtranetEndpoint>oss-cn-hangzhou.aliyuncs.com</ExtranetEndpoint>
      <Location>oss-cn-hangzhou</Location>
      <Region>cn-hangzhou</Region>
      <Name>mybucket01</Name>
      <StorageClass>Standard</StorageClass>
    </Bucket>
    <Bucket>
      <CreationDate>2014-05-15T11:18:32.000Z</CreationDate>
      <ExtranetEndpoint>oss-cn-shanghai.aliyuncs.com</ExtranetEndpoint>
      <Location>oss-cn-shanghai</Location>
      <Name>mybucket02</Name>
      <StorageClass>IA</StorageClass>
    </Bucket>
  </Buckets>
</ListAllMyBucketsResult>"#;
    let server = mock(vec![ok(&[("x-oss-request-id", "buckets-1")], body)]).await;

    let listed = server
        .client
        .list_buckets()
        .prefix("my")
        .marker("test-bucket")
        .max_keys(2)
        .send()
        .await
        .unwrap();

    assert_eq!(listed.owner_id.as_deref(), Some("owner-id"));
    assert_eq!(listed.owner_display_name.as_deref(), Some("owner-name"));
    assert_eq!(listed.prefix.as_deref(), Some("my"));
    assert_eq!(listed.marker.as_deref(), Some("test-bucket"));
    assert_eq!(listed.max_keys, 2);
    assert!(listed.is_truncated);
    assert_eq!(listed.next_marker.as_deref(), Some("mybucket10"));
    assert_eq!(listed.buckets.len(), 2);
    assert_eq!(listed.buckets[0].name, "mybucket01");
    assert_eq!(listed.buckets[0].region.as_deref(), Some("cn-hangzhou"));
    assert_eq!(
        listed.buckets[0].location.as_deref(),
        Some("oss-cn-hangzhou")
    );
    assert_eq!(
        listed.buckets[0].creation_date.as_deref(),
        Some("2014-05-14T11:18:32.000Z")
    );
    assert_eq!(
        listed.buckets[0].storage_class,
        Some(StorageClass::Standard)
    );
    assert_eq!(
        listed.buckets[0].extranet_endpoint.as_deref(),
        Some("oss-cn-hangzhou.aliyuncs.com")
    );
    assert_eq!(listed.buckets[1].storage_class, Some(StorageClass::Ia));
    assert_eq!(listed.diagnostics.request_id.as_deref(), Some("buckets-1"));

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.method(), "GET");
    // Service-level request: root path, no bucket in path or host.
    assert_eq!(request.path(), "/?marker=test-bucket&max-keys=2&prefix=my");
    // The canonical URI for ListBuckets is `/`, and the bucket must not leak
    // into the host-based virtual-host request.
    let signed = sign_with(request, "GET", "/", &[]);
    assert_eq!(signed.authorization, request.authorization());
    assert!(signed
        .canonical_request
        .starts_with("GET\n/\nmarker=test-bucket&max-keys=2&prefix=my\n"));
}

#[tokio::test]
async fn list_buckets_empty_result_is_not_an_error() {
    let body =
        r#"<ListAllMyBucketsResult><Owner><ID>o</ID></Owner><Buckets/></ListAllMyBucketsResult>"#;
    let server = mock(vec![ok(&[], body)]).await;
    let listed = server.client.list_buckets().send().await.unwrap();
    assert!(listed.buckets.is_empty());
    assert!(!listed.is_truncated);
    assert!(listed.next_marker.is_none());
}

#[tokio::test]
async fn list_objects_v2_sends_exact_query_and_decodes_keys() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Name>test-bucket</Name>
  <Prefix>dir%2F%E4%B8%AD%E6%96%87%20</Prefix>
  <Delimiter>%2F</Delimiter>
  <MaxKeys>2</MaxKeys>
  <KeyCount>2</KeyCount>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>token-2</NextContinuationToken>
  <EncodingType>url</EncodingType>
  <Contents>
    <Key>dir%2F%E4%B8%AD%E6%96%87%20a%2Bb%20c.txt</Key>
    <LastModified>2024-01-02T03:04:05.000Z</LastModified>
    <ETag>"ETAG1"</ETag>
    <Size>42</Size>
    <StorageClass>ColdArchive</StorageClass>
    <RestoreInfo>ongoing-request="false", expiry-date="Fri, 21 Dec 2012 00:00:00 GMT"</RestoreInfo>
  </Contents>
  <Contents>
    <Key>dir%2F%E4%B8%AD%E6%96%87%20raw+plus</Key>
    <LastModified>2024-01-02T03:04:06.000Z</LastModified>
    <ETag>"ETAG2"</ETag>
    <Size>0</Size>
    <StorageClass>Standard</StorageClass>
  </Contents>
  <CommonPrefixes>
    <Prefix>dir%2F%E4%B8%AD%E6%96%87%20sub%2F</Prefix>
  </CommonPrefixes>
</ListBucketResult>"#;
    let server = mock(vec![ok(&[("x-oss-request-id", "list-1")], body)]).await;

    let listed = server
        .client
        .list_objects_v2("test-bucket")
        .prefix("dir/中文 ")
        .delimiter("/")
        .token("token-1")
        .start_after("ignored/by/token")
        .max_keys(2)
        .send()
        .await
        .unwrap();

    assert_eq!(listed.bucket, "test-bucket");
    assert_eq!(listed.prefix.as_deref(), Some("dir/中文 "));
    assert_eq!(listed.delimiter.as_deref(), Some("/"));
    assert_eq!(listed.max_keys, 2);
    assert_eq!(listed.key_count, Some(2));
    assert!(listed.has_more());
    assert_eq!(listed.next_continuation_token.as_deref(), Some("token-2"));
    assert_eq!(listed.objects.len(), 2);
    // Chinese space, literal plus, and percent signs survive decoding; `+`
    // is never treated as a space.
    assert_eq!(listed.objects[0].key, "dir/中文 a+b c.txt");
    assert_eq!(listed.objects[0].size, Some(42));
    assert_eq!(
        listed.objects[0].storage_class,
        Some(StorageClass::ColdArchive)
    );
    assert_eq!(
        listed.objects[0].etag.as_ref().unwrap().as_str(),
        "\"ETAG1\""
    );
    let restore = listed.objects[0].restore_info.as_ref().unwrap();
    assert_eq!(restore.state, RestoreState::Restored);
    assert_eq!(
        restore.expiry.as_deref(),
        Some("Fri, 21 Dec 2012 00:00:00 GMT")
    );
    assert!(listed.objects[1].restore_info.is_none());
    // A literal `+` in an encoding-type=url body stays a plus, not a space.
    assert_eq!(listed.objects[1].key, "dir/中文 raw+plus");
    assert_eq!(listed.common_prefixes, vec!["dir/中文 sub/".to_owned()]);

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.method(), "GET");
    assert_eq!(
        request.path(),
        "/test-bucket/?continuation-token=token-1&delimiter=%2F&encoding-type=url&list-type=2&max-keys=2&prefix=dir%2F%E4%B8%AD%E6%96%87%20&start-after=ignored%2Fby%2Ftoken"
    );
    let signed = sign_with(request, "GET", "/test-bucket/", &[]);
    assert_eq!(signed.authorization, request.authorization());
}

#[tokio::test]
async fn list_objects_v2_empty_page_and_missing_encoding_type() {
    let body = r#"<ListBucketResult><Name>test-bucket</Name><MaxKeys>100</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>"#;
    let server = mock(vec![ok(&[], body)]).await;
    let listed = server
        .client
        .list_objects_v2("test-bucket")
        .send()
        .await
        .unwrap();
    assert!(listed.objects.is_empty());
    assert!(!listed.is_truncated);
    assert!(listed.next_continuation_token.is_none());
    assert_eq!(listed.max_keys, 100);
}

#[tokio::test]
async fn list_objects_v2_rejects_invalid_limits_before_sending() {
    let server = mock(vec![]).await;
    let client = &server.client;
    assert!(matches!(
        client.list_objects_v2("bucket-ok").max_keys(0).send().await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client
            .list_objects_v2("bucket-ok")
            .max_keys(1001)
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client
            .list_objects_v2("bucket-ok")
            .prefix("/leading")
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn get_object_streams_body_and_parses_headers() {
    let body = vec![b'x'; 700_000];
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    let body_for_server = body.clone();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        recorded.lock().unwrap().push(request);
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\ncontent-type: application/octet-stream\r\netag: \"BIGETAG\"\r\nx-oss-hash-crc64ecma: 18446744073709551615\r\nx-oss-storage-class: ColdArchive\r\nx-oss-restore: ongoing-request=\"true\"\r\naccept-ranges: bytes\r\nx-oss-request-id: get-1\r\nconnection: close\r\n\r\n",
            body_for_server.len()
        );
        socket.write_all(head.as_bytes()).await.unwrap();
        socket.write_all(&body_for_server).await.unwrap();
        let _ = socket.shutdown().await;
    });
    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, SK))
        .build()
        .unwrap();
    let mut response = client
        .get_object("bucket-ok", "big/中文 +%.bin")
        .if_match(oss_native_sdk::ETag::new("\"BIGETAG\""))
        .range(0, Some(699_999))
        .send()
        .await
        .unwrap();

    assert_eq!(
        response.content_type.as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(response.etag.as_ref().unwrap().as_str(), "\"BIGETAG\"");
    assert_eq!(response.crc64, Some(u64::MAX));
    assert_eq!(response.storage_class, Some(StorageClass::ColdArchive));
    assert_eq!(response.diagnostics.request_id.as_deref(), Some("get-1"));
    assert_eq!(response.etag.as_ref().unwrap().as_str(), "\"BIGETAG\"");

    let mut received = Vec::new();
    while let Some(chunk) = response.body.next().await {
        received.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(received.len(), body.len());
    assert_eq!(received, body);

    let requests = requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.method(), "GET");
    assert_eq!(
        request.path(),
        "/bucket-ok/big/%E4%B8%AD%E6%96%87%20%2B%25.bin"
    );
    assert_eq!(request.header("range"), Some("bytes=0-699999"));
    assert_eq!(request.header("if-match"), Some("\"BIGETAG\""));
    let signed = sign_with(
        request,
        "GET",
        "/bucket-ok/big/%E4%B8%AD%E6%96%87%20%2B%25.bin",
        &["range", "if-match"],
    );
    assert_eq!(signed.authorization, request.authorization());
    assert!(signed.canonical_request.contains("if-match:\"BIGETAG\"\n"));
    assert!(signed.canonical_request.contains("range:bytes=0-699999\n"));
}

#[tokio::test]
async fn get_object_range_response_reports_206_and_content_range() {
    let server = mock(vec![response(
        "206 Partial Content",
        &[
            ("content-length", "5"),
            ("content-range", "bytes 0-4/1024"),
            ("accept-ranges", "bytes"),
            ("etag", "\"RANGEETAG\""),
        ],
        "hello",
    )])
    .await;
    let mut response = server
        .client
        .get_object("bucket-ok", "ranged")
        .range(0, Some(4))
        .send()
        .await
        .unwrap();
    assert_eq!(response.http_status, 206);
    assert_eq!(response.content_length, Some(5));
    assert_eq!(response.content_range.as_deref(), Some("bytes 0-4/1024"));
    assert_eq!(response.accept_ranges.as_deref(), Some("bytes"));
    let mut received = Vec::new();
    while let Some(chunk) = response.body.next().await {
        received.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(received, b"hello");
}

#[tokio::test]
async fn get_object_error_document_is_classified_before_streaming() {
    let body = r#"<Error><Code>InvalidObjectState</Code><Message>The operation is not valid for the object's storage class.</Message><RequestId>cold-1</RequestId><EC>0046-00000002</EC></Error>"#;
    let server = mock(vec![response("403 Forbidden", &[], body)]).await;
    let error = server
        .client
        .get_object("bucket-ok", "cold/object.bin")
        .send()
        .await
        .unwrap_err();
    let service = error.service().expect("service error");
    assert!(service.is_object_unrestored());
    assert_eq!(service.request_id.as_deref(), Some("cold-1"));
    assert_eq!(service.ec.as_deref(), Some("0046-00000002"));
    assert!(!error.is_ambiguous_mutation());
}

#[tokio::test]
async fn get_object_truncated_body_is_unknown_without_mutation() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut chunk = [0u8; 4096];
        let _ = socket.read(&mut chunk).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\nx-oss-request-id: short-1\r\n\r\nshort",
            )
            .await
            .unwrap();
        let _ = socket.shutdown().await;
    });
    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, SK))
        .build()
        .unwrap();
    let mut response = client
        .get_object("bucket-ok", "short")
        .send()
        .await
        .unwrap();
    let mut error = None;
    while let Some(chunk) = response.body.next().await {
        match chunk {
            Ok(_) => {}
            Err(next) => {
                error = Some(next);
                break;
            }
        }
    }
    let error = error.expect("truncation must be surfaced mid-stream");
    let unknown = error.unknown().expect("unknown outcome");
    assert_eq!(unknown.operation, oss_native_sdk::Operation::GetObject);
    assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Body);
    assert_eq!(unknown.http_status, Some(200));
    assert_eq!(unknown.diagnostics.request_id.as_deref(), Some("short-1"));
    assert!(!unknown.may_have_applied);
    assert!(!error.is_ambiguous_mutation());
}

#[tokio::test]
async fn delete_object_request_and_response_headers() {
    let server = mock(vec![response(
        "204 No Content",
        &[
            ("x-oss-request-id", "delete-1"),
            ("x-oss-version-id", "v-1"),
            ("x-oss-delete-marker", "true"),
        ],
        "",
    )])
    .await;
    let deleted = server
        .client
        .delete_object("bucket-ok", "dir/中文 +%.bin")
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.bucket, "bucket-ok");
    assert_eq!(deleted.key, "dir/中文 +%.bin");
    assert_eq!(deleted.version_id.as_deref(), Some("v-1"));
    assert_eq!(deleted.delete_marker, Some(true));
    assert_eq!(deleted.diagnostics.request_id.as_deref(), Some("delete-1"));

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.method(), "DELETE");
    assert_eq!(
        request.path(),
        "/bucket-ok/dir/%E4%B8%AD%E6%96%87%20%2B%25.bin"
    );
    assert!(request.header("range").is_none());
    let signed = sign_with(
        request,
        "DELETE",
        "/bucket-ok/dir/%E4%B8%AD%E6%96%87%20%2B%25.bin",
        &[],
    );
    assert_eq!(signed.authorization, request.authorization());
}

#[tokio::test]
async fn delete_multiple_objects_sends_exact_body_and_content_md5() {
    let keys = vec!["a&b".to_owned(), "dir/c d".to_owned()];
    let expected_body = "<Delete><Quiet>false</Quiet><Object><Key>a&amp;b</Key></Object><Object><Key>dir/c d</Key></Object></Delete>";
    let expected_md5 = {
        use base64::Engine as _;
        use md5::Digest as _;
        base64::engine::general_purpose::STANDARD.encode(md5::Md5::digest(expected_body.as_bytes()))
    };
    let body = format!(
        r#"<DeleteResult><Deleted><Key>{}</Key></Deleted><Deleted><Key>dir/c d</Key></Deleted></DeleteResult>"#,
        "a&amp;b"
    );
    let server = mock(vec![ok(&[("x-oss-request-id", "batch-1")], &body)]).await;

    let response = server
        .client
        .delete_multiple_objects("bucket-ok", keys.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.deleted, keys);
    assert!(response.errors.is_empty());
    assert!(!response.quiet);

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.method(), "POST");
    assert_eq!(request.path(), "/bucket-ok/?delete");
    assert_eq!(
        String::from_utf8(request.body.clone()).unwrap(),
        expected_body
    );
    assert_eq!(request.header("content-md5"), Some(expected_md5.as_str()));
    assert_eq!(request.header("content-type"), Some("application/xml"));
    assert_eq!(signed_content_length(request), expected_body.len());
    let signed = sign_with(request, "POST", "/bucket-ok/", &["content-length"]);
    assert_eq!(signed.authorization, request.authorization());
    assert!(signed.canonical_request.contains("\ncontent-md5:"));
}

fn signed_content_length(request: &Recorded) -> usize {
    request
        .header("content-length")
        .expect("content-length")
        .parse()
        .unwrap()
}

#[tokio::test]
async fn delete_multiple_objects_quiet_blank_body_confirms_request_only() {
    let server = mock(vec![response(
        "200 OK",
        &[("x-oss-request-id", "quiet-1")],
        "",
    )])
    .await;
    let response = server
        .client
        .delete_multiple_objects("bucket-ok", vec!["a".into(), "b".into()])
        .quiet(true)
        .send()
        .await
        .unwrap();
    assert!(response.quiet);
    assert!(response.deleted.is_empty());
    assert!(response.errors.is_empty());
    assert_eq!(response.diagnostics.request_id.as_deref(), Some("quiet-1"));

    let requests = server.requests.lock().unwrap();
    assert_eq!(
        String::from_utf8(requests[0].body.clone()).unwrap(),
        "<Delete><Quiet>true</Quiet><Object><Key>a</Key></Object><Object><Key>b</Key></Object></Delete>"
    );
}

#[tokio::test]
async fn delete_multiple_objects_does_not_infer_success_for_omitted_keys() {
    // OSS's documented verbose response lists only deleted keys. A missing key
    // must not be reported as deleted.
    let body = r#"<DeleteResult><Deleted><Key>a</Key></Deleted></DeleteResult>"#;
    let server = mock(vec![ok(&[], body)]).await;
    let response = server
        .client
        .delete_multiple_objects("bucket-ok", vec!["a".into(), "b".into(), "c".into()])
        .send()
        .await
        .unwrap();
    assert_eq!(response.deleted, vec!["a".to_owned()]);
    assert!(response.errors.is_empty());
}

#[tokio::test]
async fn delete_multiple_objects_exposes_explicit_per_key_errors_when_supplied() {
    let body = r#"<DeleteResult><Deleted><Key>ok</Key></Deleted><Error><Key>bad</Key><Code>AccessDenied</Code><Message>no permission</Message></Error></DeleteResult>"#;
    let server = mock(vec![ok(&[], body)]).await;
    let response = server
        .client
        .delete_multiple_objects("bucket-ok", vec!["ok".into(), "bad".into()])
        .send()
        .await
        .unwrap();
    assert_eq!(response.deleted, vec!["ok".to_owned()]);
    assert_eq!(response.errors.len(), 1);
    assert_eq!(response.errors[0].key, "bad");
    assert_eq!(response.errors[0].code, "AccessDenied");
    assert_eq!(response.errors[0].message.as_deref(), Some("no permission"));
}

#[tokio::test]
async fn delete_multiple_objects_preserves_exact_xml_key_bytes() {
    // `<Key>draft </Key>` names the object with the trailing space. Trimming it
    // would falsely confirm the requested `draft`, which was not deleted.
    let body = r#"<DeleteResult><Deleted><Key>draft </Key></Deleted><Error><Key>draft</Key><Code>AccessDenied</Code><Message>denied</Message></Error></DeleteResult>"#;
    let server = mock(vec![ok(&[], body)]).await;
    let response = server
        .client
        .delete_multiple_objects("bucket-ok", vec!["draft ".into(), "draft".into()])
        .send()
        .await
        .unwrap();
    assert_eq!(response.deleted, vec!["draft ".to_owned()]);
    assert_eq!(response.errors.len(), 1);
    assert_eq!(response.errors[0].key, "draft");

    let requests = server.requests.lock().unwrap();
    assert_eq!(
        String::from_utf8(requests[0].body.clone()).unwrap(),
        "<Delete><Quiet>false</Quiet><Object><Key>draft </Key></Object><Object><Key>draft</Key></Object></Delete>"
    );
}

#[tokio::test]
async fn delete_multiple_objects_decodes_url_encoded_key_bytes_exactly() {
    let body = r#"<DeleteResult><EncodingType>url</EncodingType><Deleted><Key>draft%20</Key></Deleted></DeleteResult>"#;
    let server = mock(vec![ok(&[], body)]).await;
    let response = server
        .client
        .delete_multiple_objects("bucket-ok", vec!["draft ".into()])
        .send()
        .await
        .unwrap();
    assert_eq!(response.deleted, vec!["draft ".to_owned()]);
}

#[tokio::test]
async fn delete_multiple_per_key_error_diagnostics_are_scrubbed_but_key_is_kept() {
    const REFLECTED_SECRET: &str = "{{SECRET_2mz6r6uf5ae4g2l4h6m2dkz2pu}}";
    const REFLECTED_TOKEN: &str = "{{SECRET_c4fveay3jb3n7f7r2eppnkj7ta}}";

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        let authorization = request.authorization().to_owned();
        recorded.lock().unwrap().push(request);
        let body = format!(
            "<DeleteResult><Deleted><Key>ok</Key></Deleted><Error><Key>bad-key</Key><Code>{REFLECTED_SECRET}</Code><Message>token {REFLECTED_TOKEN} authorization {authorization}</Message></Error></DeleteResult>"
        );
        let response = response("200 OK", &[("x-oss-request-id", "delete-per-key")], &body);
        socket.write_all(response.as_bytes()).await.unwrap();
    });

    let client = Client::builder()
        .endpoint(format!("http://127.0.0.1:{port}"))
        .region("cn-hangzhou")
        .credentials(Credentials::new(AK, REFLECTED_SECRET).with_security_token(REFLECTED_TOKEN))
        .build()
        .unwrap();
    let response = client
        .delete_multiple_objects("bucket-ok", vec!["ok".into(), "bad-key".into()])
        .send()
        .await
        .unwrap();

    assert_eq!(response.deleted, vec!["ok".to_owned()]);
    assert_eq!(response.errors.len(), 1);
    // The key is needed for reconciliation and is kept exactly as returned.
    assert_eq!(response.errors[0].key, "bad-key");
    assert_eq!(response.errors[0].code, "<redacted>");
    let message = response.errors[0].message.as_deref().unwrap();
    assert!(message.contains("<redacted>"));
    assert!(!message.contains(REFLECTED_TOKEN));

    let rendered = format!("{response:?}");
    assert!(!rendered.contains(REFLECTED_SECRET));
    assert!(!rendered.contains(REFLECTED_TOKEN));
    assert!(!rendered.contains("Signature="));
    let authorization = requests.lock().unwrap()[0].authorization().to_owned();
    assert!(!authorization.is_empty());
    assert!(!rendered.contains(&authorization));
}

#[tokio::test]
async fn delete_multiple_objects_rejects_more_than_1000_keys() {
    let server = mock(vec![]).await;
    let error = server
        .client
        .delete_multiple_objects(
            "bucket-ok",
            (0..1001).map(|index| format!("k{index}")).collect(),
        )
        .send()
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidInput(_)));
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn restore_object_started_already_restored_and_in_progress() {
    let started =
        server_with_restore_response("202 Accepted", &[("x-oss-request-id", "restore-202")]).await;
    let started_response = started
        .client
        .restore_object("bucket-ok", "cold/object.bin")
        .days(30)
        .tier(oss_native_sdk::RestoreTier::Expedited)
        .send()
        .await
        .unwrap();
    assert_eq!(started_response.outcome, RestoreOutcome::Started);
    assert_eq!(
        started_response.diagnostics.request_id.as_deref(),
        Some("restore-202")
    );
    {
        let requests = started.requests.lock().unwrap();
        let request = &requests[0];
        assert_eq!(request.method(), "POST");
        assert_eq!(request.path(), "/bucket-ok/cold/object.bin?restore");
        assert_eq!(
            String::from_utf8(request.body.clone()).unwrap(),
            "<RestoreRequest><Days>30</Days><JobParameters><Tier>Expedited</Tier></JobParameters></RestoreRequest>"
        );
        assert_eq!(request.header("content-type"), Some("application/xml"));
        let signed = sign_with(
            request,
            "POST",
            "/bucket-ok/cold/object.bin",
            &["content-length"],
        );
        assert_eq!(signed.authorization, request.authorization());
        assert!(signed
            .canonical_request
            .starts_with("POST\n/bucket-ok/cold/object.bin\nrestore\n"));
    }

    let already = server_with_restore_response(
        "200 OK",
        &[
            ("x-oss-request-id", "restore-200"),
            ("x-oss-object-restore-priority", "Standard"),
        ],
    )
    .await;
    let restored = already
        .client
        .restore_object("bucket-ok", "cold/object.bin")
        .days(2)
        .send()
        .await
        .unwrap();
    assert_eq!(restored.outcome, RestoreOutcome::AlreadyRestored);
    assert_eq!(
        restored.priority,
        Some(oss_native_sdk::RestoreTier::Standard)
    );
    {
        let requests = already.requests.lock().unwrap();
        assert_eq!(
            String::from_utf8(requests[0].body.clone()).unwrap(),
            "<RestoreRequest><Days>2</Days></RestoreRequest>"
        );
    }

    let body = r#"<Error><Code>RestoreAlreadyInProgress</Code><Message>The restore operation is in progress.</Message><RequestId>restore-409</RequestId></Error>"#;
    let server = mock(vec![response("409 Conflict", &[], body)]).await;
    let response = server
        .client
        .restore_object("bucket-ok", "cold/object.bin")
        .days(2)
        .send()
        .await
        .unwrap();
    assert_eq!(response.outcome, RestoreOutcome::InProgress);
    assert_eq!(
        response.diagnostics.request_id.as_deref(),
        Some("restore-409")
    );
}

async fn server_with_restore_response(status: &str, headers: &[(&str, &str)]) -> Mock {
    mock(vec![response(status, headers, "")]).await
}

#[tokio::test]
async fn restore_object_requires_days_and_valid_range() {
    let server = mock(vec![]).await;
    let error = server
        .client
        .restore_object("bucket-ok", "k")
        .send()
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidInput(_)));
    for days in [0, 366] {
        let error = server
            .client
            .restore_object("bucket-ok", "k")
            .days(days)
            .send()
            .await
            .unwrap_err();
        assert!(matches!(error, Error::InvalidInput(_)), "days={days}");
    }
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn restore_object_other_service_errors_are_not_swallowed() {
    let body = r#"<Error><Code>OperationNotSupported</Code><Message>not an archive object</Message><RequestId>restore-400</RequestId></Error>"#;
    let server = mock(vec![response("400 Bad Request", &[], body)]).await;
    let error = server
        .client
        .restore_object("bucket-ok", "standard")
        .days(2)
        .send()
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert_eq!(service.code.as_deref(), Some("OperationNotSupported"));
    assert!(!service.is_restore_in_progress());
}

#[tokio::test]
async fn list_multipart_uploads_sends_both_markers_and_exposes_both_cursors() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListMultipartUploadsResult>
  <Bucket>bucket-ok</Bucket>
  <KeyMarker>dir%2F%E4%B8%AD%E6%96%87%20</KeyMarker>
  <UploadIdMarker>upload-1</UploadIdMarker>
  <NextKeyMarker>dir%2Fz%2Bb</NextKeyMarker>
  <NextUploadIdMarker>upload-2</NextUploadIdMarker>
  <MaxUploads>3</MaxUploads>
  <IsTruncated>true</IsTruncated>
  <EncodingType>url</EncodingType>
  <Upload>
    <Key>dir%2F%E4%B8%AD%E6%96%87%20a%2Bb</Key>
    <UploadId>upload-1</UploadId>
    <Initiated>2024-02-03T04:05:06.000Z</Initiated>
    <StorageClass>ColdArchive</StorageClass>
  </Upload>
</ListMultipartUploadsResult>"#;
    let server = mock(vec![ok(&[("x-oss-request-id", "mpu-1")], body)]).await;
    let listed = server
        .client
        .list_multipart_uploads("bucket-ok")
        .prefix("dir/中文 ")
        .key_marker("dir/中文 ")
        .upload_id_marker("upload-1")
        .max_uploads(3)
        .send()
        .await
        .unwrap();

    assert_eq!(listed.key_marker.as_deref(), Some("dir/中文 "));
    assert_eq!(listed.upload_id_marker.as_deref(), Some("upload-1"));
    assert_eq!(listed.next_key_marker.as_deref(), Some("dir/z+b"));
    assert_eq!(listed.next_upload_id_marker.as_deref(), Some("upload-2"));
    assert!(listed.has_more());
    assert_eq!(listed.uploads.len(), 1);
    assert_eq!(listed.uploads[0].key, "dir/中文 a+b");
    assert_eq!(listed.uploads[0].upload_id, "upload-1");
    assert_eq!(
        listed.uploads[0].storage_class,
        Some(StorageClass::ColdArchive)
    );

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.method(), "GET");
    assert_eq!(
        request.path(),
        "/bucket-ok/?encoding-type=url&key-marker=dir%2F%E4%B8%AD%E6%96%87%20&max-uploads=3&prefix=dir%2F%E4%B8%AD%E6%96%87%20&upload-id-marker=upload-1&uploads"
    );
    let signed = sign_with(request, "GET", "/bucket-ok/", &[]);
    assert_eq!(signed.authorization, request.authorization());
}

#[tokio::test]
async fn head_object_exposes_parsed_restore_and_raw_field() {
    let server = mock(vec![response(
        "200 OK",
        &[
            ("etag", "\"COLD\""),
            (
                "x-oss-restore",
                "ongoing-request=\"false\", expiry-date=\"Fri, 21 Dec 2012 00:00:00 GMT\"",
            ),
        ],
        "",
    )])
    .await;
    let head = server
        .client
        .head_object("bucket-ok", "cold")
        .send()
        .await
        .unwrap();
    assert_eq!(
        head.restore.as_deref(),
        Some("ongoing-request=\"false\", expiry-date=\"Fri, 21 Dec 2012 00:00:00 GMT\"")
    );
    let restore = head.restore_info.as_ref().unwrap();
    assert_eq!(restore.state, RestoreState::Restored);
    assert_eq!(
        restore.expiry.as_deref(),
        Some("Fri, 21 Dec 2012 00:00:00 GMT")
    );
    assert_eq!(restore.raw, head.restore.as_deref().unwrap());

    let server = mock(vec![response(
        "200 OK",
        &[("x-oss-restore", "ongoing-request=\"true\"")],
        "",
    )])
    .await;
    let head = server
        .client
        .head_object("bucket-ok", "cold")
        .send()
        .await
        .unwrap();
    assert_eq!(
        head.restore_info.as_ref().unwrap().state,
        RestoreState::InProgress
    );
    assert!(head.restore_info.unwrap().expiry.is_none());
}

#[tokio::test]
async fn list_multipart_uploads_continues_after_decoded_control_character_marker() {
    // `NextKeyMarker` is an opaque key cursor. A decoded newline is a valid
    // query value and must be percent-encoded again for the next page, not
    // validated as an object-key path.
    let first = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListMultipartUploadsResult>
  <Bucket>bucket-ok</Bucket>
  <NextKeyMarker>part%0Aname</NextKeyMarker>
  <NextUploadIdMarker>upload-2</NextUploadIdMarker>
  <MaxUploads>1</MaxUploads>
  <IsTruncated>true</IsTruncated>
  <EncodingType>url</EncodingType>
  <Upload>
    <Key>part%0Aname</Key>
    <UploadId>upload-1</UploadId>
  </Upload>
</ListMultipartUploadsResult>"#;
    let second = r#"<ListMultipartUploadsResult><Bucket>bucket-ok</Bucket><IsTruncated>false</IsTruncated><EncodingType>url</EncodingType></ListMultipartUploadsResult>"#;
    let server = mock(vec![ok(&[], first), ok(&[], second)]).await;

    let page = server
        .client
        .list_multipart_uploads("bucket-ok")
        .max_uploads(1)
        .send()
        .await
        .unwrap();
    assert!(page.has_more());
    let next_key = page.next_key_marker.clone().unwrap();
    assert_eq!(next_key, "part\nname");

    let next = server
        .client
        .list_multipart_uploads("bucket-ok")
        .max_uploads(1)
        .key_marker(next_key)
        .upload_id_marker(page.next_upload_id_marker.clone().unwrap())
        .send()
        .await
        .unwrap();
    assert!(!next.has_more());

    let requests = server.requests.lock().unwrap();
    let request = &requests[1];
    assert_eq!(request.method(), "GET");
    assert_eq!(
        request.path(),
        "/bucket-ok/?encoding-type=url&key-marker=part%0Aname&max-uploads=1&upload-id-marker=upload-2&uploads"
    );
    let signed = sign_with(request, "GET", "/bucket-ok/", &[]);
    assert_eq!(signed.authorization, request.authorization());
    assert!(signed.canonical_request.contains("key-marker=part%0Aname"));
}

#[tokio::test]
async fn head_object_malformed_restore_expiry_is_unknown_and_retains_raw() {
    for header in [
        "ongoing-request=\"false\"",
        "ongoing-request=\"false\", expiry-date=\"not-a-date\"",
        "ongoing-request=\"false\", expiry-date=\"\"",
        "ongoing-request=\"false\", expiry-date=\"Fri, 32 Dec 2012 00:00:00 GMT\"",
        "ongoing-request=\"false\", not-expiry-date=\"Fri, 21 Dec 2012 00:00:00 GMT\"",
        "ongoing-request=\"false\", expiry-date=\"Fri, 21 Dec 2012 00:00:00 GMT\"garbage",
        "ongoing-request=\"false\", expiry-date=\"Fri, 21 Dec 2012 00:00:00 GMT\", EXPIRY-DATE=\"Fri, 21 Dec 2012 00:00:00 GMT\"",
        "ongoing-request=\"false\", expiry-date=\"Fri, 21 Dec 2012 00:00:00 GMT\", ongoing-request=\"true\"",
    ] {
        let server = mock(vec![response("200 OK", &[("x-oss-restore", header)], "")]).await;
        let head = server
            .client
            .head_object("bucket-ok", "cold")
            .send()
            .await
            .unwrap();
        assert_eq!(head.restore.as_deref(), Some(header));
        let restore = head.restore_info.as_ref().unwrap();
        assert_eq!(restore.state, RestoreState::Unknown, "header {header:?}");
        assert!(restore.expiry.is_none(), "header {header:?}");
        assert_eq!(restore.raw, header);
    }
}

#[tokio::test]
async fn list_objects_v2_malformed_restore_info_is_unknown_and_retains_raw() {
    let raw = r#"ongoing-request="false", not-expiry-date="Fri, 21 Dec 2012 00:00:00 GMT""#;
    let body = format!(
        r#"<ListBucketResult><Name>bucket-ok</Name><MaxKeys>1</MaxKeys><KeyCount>1</KeyCount><IsTruncated>false</IsTruncated><EncodingType>url</EncodingType><Contents><Key>cold</Key><RestoreInfo>{raw}</RestoreInfo></Contents></ListBucketResult>"#
    );
    let server = mock(vec![ok(&[], &body)]).await;
    let listed = server
        .client
        .list_objects_v2("bucket-ok")
        .send()
        .await
        .unwrap();
    let restore = listed.objects[0].restore_info.as_ref().unwrap();
    assert_eq!(restore.state, RestoreState::Unknown);
    assert!(restore.expiry.is_none());
    assert_eq!(restore.raw, raw);
}

#[tokio::test]
async fn service_error_classification_covers_auth_region_restore_and_timeout() {
    // AccessDenied plus RequestId and EC.
    let body = r#"<Error><Code>AccessDenied</Code><Message>denied</Message><RequestId>auth-1</RequestId><EC>0003-00000001</EC></Error>"#;
    let server = mock(vec![response("403 Forbidden", &[], body)]).await;
    let error = server
        .client
        .get_object("bucket-ok", "k")
        .send()
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert!(service.is_auth_failure());
    assert!(service.is_access_denied());
    assert!(!service.is_signature_mismatch());
    assert!(!service.is_object_unrestored());
    assert_eq!(service.request_id.as_deref(), Some("auth-1"));
    assert_eq!(service.ec.as_deref(), Some("0003-00000001"));

    // Signature mismatch.
    let body = r#"<Error><Code>SignatureDoesNotMatch</Code><Message>bad signature</Message><RequestId>sig-1</RequestId></Error>"#;
    let server = mock(vec![response("403 Forbidden", &[], body)]).await;
    let service = server
        .client
        .list_objects_v2("bucket-ok")
        .send()
        .await
        .unwrap_err();
    let service = service.service().unwrap().clone();
    assert!(service.is_auth_failure());
    assert!(service.is_signature_mismatch());

    // Invalid AccessKey is an auth failure with a distinct code.
    let body = r#"<Error><Code>InvalidAccessKeyId</Code><Message>unknown access key</Message><RequestId>ak-1</RequestId></Error>"#;
    let server = mock(vec![response("403 Forbidden", &[], body)]).await;
    let service = server.client.list_buckets().send().await.unwrap_err();
    let service = service.service().unwrap().clone();
    assert!(service.is_auth_failure());
    assert!(service.is_invalid_access_key());
    assert!(!service.is_access_denied());

    // Wrong region: PermanentRedirect with a sanitized Endpoint.
    let body = r#"<Error><Code>PermanentRedirect</Code><Message>wrong region</Message><Endpoint>oss-cn-shanghai.aliyuncs.com</Endpoint><RequestId>region-1</RequestId></Error>"#;
    let server = mock(vec![response("301 Moved Permanently", &[], body)]).await;
    let error = server
        .client
        .list_objects_v2("bucket-ok")
        .send()
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert!(service.is_wrong_region());
    assert!(!service.is_auth_failure());
    assert_eq!(
        service.endpoint.as_deref(),
        Some("oss-cn-shanghai.aliyuncs.com")
    );
    // Redirects are never followed.
    assert_eq!(server.requests.lock().unwrap().len(), 1);

    // A malformed Endpoint value is dropped, not trusted.
    let body = r#"<Error><Code>PermanentRedirect</Code><Message>wrong region</Message><Endpoint>https://user:pass@evil.example/x</Endpoint></Error>"#;
    let server = mock(vec![response("301 Moved Permanently", &[], body)]).await;
    let error = server
        .client
        .list_objects_v2("bucket-ok")
        .send()
        .await
        .unwrap_err();
    assert!(error.service().unwrap().endpoint.is_none());

    // Service timeout is definite and retryable by the caller.
    let server = mock(vec![response("504 Gateway Timeout", &[], "")]).await;
    let error = server
        .client
        .get_object("bucket-ok", "k")
        .send()
        .await
        .unwrap_err();
    assert!(error.is_timeout());
    assert!(!error.is_not_found());

    // A 408 timeout is the same class, including on the request-timeout code.
    let body = r#"<Error><Code>RequestTimeout</Code><Message>timeout</Message><RequestId>to-1</RequestId></Error>"#;
    let server = mock(vec![response("408 Request Timeout", &[], body)]).await;
    let error = server
        .client
        .get_object("bucket-ok", "k")
        .send()
        .await
        .unwrap_err();
    assert!(error.is_timeout());

    // Missing key is a 404; HEAD without a body still classifies.
    let server = mock(vec![response("404 Not Found", &[], "")]).await;
    let error = server
        .client
        .get_object("bucket-ok", "missing")
        .send()
        .await
        .unwrap_err();
    assert!(error.is_not_found());
    assert!(!error.is_timeout());
}

#[tokio::test]
async fn wrong_region_endpoint_hint_is_a_strict_normalized_hostname() {
    // A usable hint is a bare lowercase hostname. Anything that could smuggle
    // credential material through URL normalization is rejected before it is
    // retained, and the SDK never routes to the hint.
    let (hint, rendered) = wrong_region_hint("oss-cn-shanghai.aliyuncs.com").await;
    assert_eq!(hint.as_deref(), Some("oss-cn-shanghai.aliyuncs.com"));
    assert!(rendered.contains("oss-cn-shanghai.aliyuncs.com"));

    let (hint, _) = wrong_region_hint("OSS-CN-SHANGHAI.ALIYUNCS.COM").await;
    assert_eq!(hint.as_deref(), Some("oss-cn-shanghai.aliyuncs.com"));

    for invalid in [
        "https://oss-cn-shanghai.aliyuncs.com",
        "oss-cn-shanghai.aliyuncs.com/path",
        "oss-cn-shanghai.aliyuncs.com?x=1",
        "user@oss-cn-shanghai.aliyuncs.com",
        "oss-cn-shanghai.aliyuncs.com:443",
        "oss-cn-shanghai.aliyuncs.com#fragment",
        "%6Fss-cn-shanghai.aliyuncs.com",
        "oss_cn_shanghai.aliyuncs.com",
        "localhost",
        "oss-cn-shanghai.aliyuncs.com.",
    ] {
        let (hint, rendered) = wrong_region_hint(invalid).await;
        assert_eq!(hint, None, "unexpected endpoint hint for {invalid:?}");
        assert!(!rendered.contains(AK), "credential leaked for {invalid:?}");
        assert!(!rendered.contains(SK), "secret leaked for {invalid:?}");
    }

    // OSS hostnames are case-normalized. A reflected uppercase AccessKey ID
    // must not reappear as lowercase because redaction ran before that step.
    let (hint, rendered) = wrong_region_hint(&format!(
        "{}.oss-cn-shanghai.aliyuncs.com",
        AK.to_ascii_uppercase()
    ))
    .await;
    assert_eq!(hint, None);
    assert!(!rendered.contains(AK));
    assert!(!rendered.to_ascii_lowercase().contains(AK));

    // A percent-encoded credential is decoded by `Url` normalization. Reject
    // the syntax instead of validating the decoded host and retaining it.
    let encoded = AK
        .bytes()
        .map(|byte| format!("%{:02X}", byte as u32))
        .collect::<String>();
    let (hint, rendered) =
        wrong_region_hint(&format!("{encoded}.oss-cn-shanghai.aliyuncs.com")).await;
    assert_eq!(hint, None);
    assert!(!rendered.contains(AK));
}

#[tokio::test]
async fn wrong_region_endpoint_cannot_reflect_credentials() {
    let body = format!(
        "<Error><Code>PermanentRedirect</Code><Message>wrong region</Message><Endpoint>prefix{}suffix.example.invalid</Endpoint><RequestId>region-redact</RequestId></Error>",
        AK.to_ascii_uppercase()
    );
    let server = mock(vec![response("301 Moved Permanently", &[], &body)]).await;
    let error = server
        .client
        .list_objects_v2("bucket-ok")
        .send()
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert!(service.is_wrong_region());
    // Even within a hostname label, the normalized credential is sensitive.
    assert!(service.endpoint.is_none());
    let rendered = format!("{error} {error:?} {service:?}");
    assert!(!rendered.to_ascii_lowercase().contains(AK));
    assert!(!rendered.contains(SK));

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(
        request.authorization(),
        sign_with(request, "GET", "/bucket-ok/", &[]).authorization
    );
}

#[tokio::test]
async fn list_objects_v2_continuation_token_round_trips_to_an_empty_last_page() {
    let first = r#"<ListBucketResult><Name>bucket-ok</Name><MaxKeys>1</MaxKeys><KeyCount>1</KeyCount><IsTruncated>true</IsTruncated><NextContinuationToken>opaque%2Btoken%2F1</NextContinuationToken><EncodingType>url</EncodingType><Contents><Key>a</Key><Size>1</Size></Contents></ListBucketResult>"#;
    let second = r#"<ListBucketResult><Name>bucket-ok</Name><MaxKeys>1</MaxKeys><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated><EncodingType>url</EncodingType></ListBucketResult>"#;
    let server = mock(vec![ok(&[], first), ok(&[], second)]).await;

    let page = server
        .client
        .list_objects_v2("bucket-ok")
        .max_keys(1)
        .send()
        .await
        .unwrap();
    assert!(page.has_more());
    let token = page.next_continuation_token.clone().unwrap();
    // NextContinuationToken is URL-encoded when EncodingType=url and is decoded
    // back to the opaque token the next request must send.
    assert_eq!(token, "opaque+token/1");

    let last = server
        .client
        .list_objects_v2("bucket-ok")
        .max_keys(1)
        .token(token)
        .send()
        .await
        .unwrap();
    assert!(!last.has_more());
    assert!(last.objects.is_empty());
    assert!(last.next_continuation_token.is_none());

    let requests = server.requests.lock().unwrap();
    assert!(requests[1]
        .path()
        .contains("continuation-token=opaque%2Btoken%2F1"));
}

async fn wrong_region_hint(endpoint: &str) -> (Option<String>, String) {
    let body = format!(
        "<Error><Code>PermanentRedirect</Code><Message>wrong region</Message><Endpoint>{endpoint}</Endpoint><RequestId>endpoint-hint</RequestId></Error>"
    );
    let server = mock(vec![response("301 Moved Permanently", &[], &body)]).await;
    let error = server
        .client
        .list_objects_v2("bucket-ok")
        .send()
        .await
        .unwrap_err();
    let service = error.service().expect("service error");
    let rendered = format!("{error} {error:?} {service:?}");
    (service.endpoint.clone(), rendered)
}

#[tokio::test]
async fn get_object_zero_length_body_streams_empty() {
    let server = mock(vec![ok(
        &[("etag", "\"EMPTY\""), ("x-oss-request-id", "empty-1")],
        "",
    )])
    .await;
    let mut response = server
        .client
        .get_object("bucket-ok", "empty")
        .send()
        .await
        .unwrap();
    assert_eq!(response.content_length, Some(0));
    let mut received = Vec::new();
    while let Some(chunk) = response.body.next().await {
        received.extend_from_slice(&chunk.unwrap());
    }
    assert!(received.is_empty());
}

#[tokio::test]
async fn get_object_acl_sends_signed_subresource_and_parses_owner_and_grant() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<AccessControlPolicy>
  <Owner>
    <ID>owner-1</ID>
    <DisplayName>owner name</DisplayName>
  </Owner>
  <AccessControlList>
    <Grant>public-read </Grant>
  </AccessControlList>
</AccessControlPolicy>"#;
    let server = mock(vec![ok(&[("x-oss-request-id", "acl-1")], body)]).await;

    let result = server
        .client
        .get_object_acl("bucket-ok", "dir/对象 a+b%.txt")
        .send()
        .await
        .unwrap();

    assert_eq!(result.acl, ObjectAcl::PublicRead);
    assert!(result.raw_acl.is_none());
    assert_eq!(result.owner_id.as_deref(), Some("owner-1"));
    assert_eq!(result.owner_display_name.as_deref(), Some("owner name"));
    assert_eq!(result.diagnostics.request_id.as_deref(), Some("acl-1"));

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.method(), "GET");
    assert_eq!(
        request.path(),
        "/bucket-ok/dir/%E5%AF%B9%E8%B1%A1%20a%2Bb%25.txt?acl"
    );
    assert!(request.body.is_empty());
    let signed = sign_with(
        request,
        "GET",
        "/bucket-ok/dir/%E5%AF%B9%E8%B1%A1%20a%2Bb%25.txt",
        &[],
    );
    assert_eq!(signed.authorization, request.authorization());
}

#[tokio::test]
async fn get_object_acl_keeps_all_documented_values_distinct() {
    let responses = [
        ("default", ObjectAcl::Default),
        ("private", ObjectAcl::Private),
        ("public-read", ObjectAcl::PublicRead),
        ("public-read-write", ObjectAcl::PublicReadWrite),
    ];
    let mut server_responses = Vec::new();
    for (wire, _) in responses {
        server_responses.push(ok(
            &[("x-oss-request-id", "acl-value")],
            &format!(
                "<AccessControlPolicy><AccessControlList><Grant>{wire}</Grant></AccessControlList></AccessControlPolicy>"
            ),
        ));
    }
    let server = mock(server_responses).await;

    for (wire, expected) in responses {
        let result = server
            .client
            .get_object_acl("bucket-ok", "k")
            .send()
            .await
            .unwrap();
        assert_eq!(result.acl, expected, "wire value {wire:?}");
        assert!(result.raw_acl.is_none(), "wire value {wire:?}");
        assert_ne!(result.acl, ObjectAcl::Unknown, "wire value {wire:?}");
    }
}

#[tokio::test]
async fn get_object_acl_unknown_grant_is_unknown_not_default() {
    let body = r#"<AccessControlPolicy>
  <Owner><ID>owner-1</ID><DisplayName>owner</DisplayName></Owner>
  <AccessControlList><Grant>authenticated-read</Grant></AccessControlList>
</AccessControlPolicy>"#;
    let server = mock(vec![ok(&[("x-oss-request-id", "acl-unknown")], body)]).await;

    let result = server
        .client
        .get_object_acl("bucket-ok", "k")
        .send()
        .await
        .unwrap();

    assert_eq!(result.acl, ObjectAcl::Unknown);
    assert_ne!(result.acl, ObjectAcl::Default);
    assert_eq!(result.raw_acl.as_deref(), Some("authenticated-read"));
}

#[tokio::test]
async fn get_object_acl_malformed_documents_are_decode_errors_not_default() {
    let bodies = [
        r#"<AccessControlPolicy><Owner><ID>owner-1</ID></Owner></AccessControlPolicy>"#,
        r#"<AccessControlPolicy><AccessControlList><Grant> </Grant></AccessControlList></AccessControlPolicy>"#,
        r#"<AccessControlPolicy><AccessControlList><Grant>private</Grant><Grant>public-read</Grant></AccessControlList></AccessControlPolicy>"#,
        r#"<AccessControlPolicy><AccessControlList><Grant><Name>private</Name></Grant></AccessControlList></AccessControlPolicy>"#,
        r#"<AccessControlPolicyX><AccessControlList><Grant>private</Grant></AccessControlList></AccessControlPolicyX>"#,
        r#"<AccessControlPolicy><AccessControlList><Grant>private</Grant>"#,
        // Only literal XML whitespace is allowed as text outside the root.
        r#"<AccessControlPolicy><AccessControlList><Grant>private</Grant></AccessControlList></AccessControlPolicy>junk"#,
        r#"junk<AccessControlPolicy><AccessControlList><Grant>private</Grant></AccessControlList></AccessControlPolicy>"#,
        r#"<![CDATA[junk]]><AccessControlPolicy><AccessControlList><Grant>private</Grant></AccessControlList></AccessControlPolicy>"#,
        r#"<AccessControlPolicy><AccessControlList><Grant>private</Grant></AccessControlList></AccessControlPolicy><![CDATA[ ]]>"#,
        r#"<AccessControlPolicy><AccessControlList><Grant>private</Grant></AccessControlList></AccessControlPolicy>&#x20;"#,
        // Stray non-whitespace text where the documented shape has none.
        r#"<AccessControlPolicy>junk<AccessControlList><Grant>private</Grant></AccessControlList></AccessControlPolicy>"#,
        r#"<AccessControlPolicy><AccessControlList>junk<Grant>private</Grant></AccessControlList></AccessControlPolicy>"#,
    ];
    let server = mock(
        bodies
            .iter()
            .map(|body| ok(&[("x-oss-request-id", "acl-bad")], body))
            .collect(),
    )
    .await;

    for body in bodies {
        let error = server
            .client
            .get_object_acl("bucket-ok", "k")
            .send()
            .await
            .unwrap_err();
        match error {
            Error::OutcomeUnknown(unknown) => {
                assert_eq!(unknown.operation, oss_native_sdk::Operation::GetObjectAcl);
                assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
                assert_eq!(unknown.http_status, Some(200));
                assert_eq!(unknown.diagnostics.request_id.as_deref(), Some("acl-bad"));
                assert!(!unknown.may_have_applied);
            }
            other => panic!("expected a decode error for {body:?}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn get_object_acl_allows_whitespace_outside_the_root() {
    let body = "\n  <AccessControlPolicy>\n    <AccessControlList><Grant>private</Grant></AccessControlList>\n  </AccessControlPolicy>\n";
    let server = mock(vec![ok(&[("x-oss-request-id", "acl-ws")], body)]).await;

    let result = server
        .client
        .get_object_acl("bucket-ok", "k")
        .send()
        .await
        .unwrap();
    assert_eq!(result.acl, ObjectAcl::Private);
}

#[tokio::test]
async fn get_object_acl_requires_documented_200_status() {
    let valid_body = r#"<AccessControlPolicy><AccessControlList><Grant>private</Grant></AccessControlList></AccessControlPolicy>"#;
    let server = mock(vec![
        response("204 No Content", &[("x-oss-request-id", "acl-204")], ""),
        response(
            "206 Partial Content",
            &[("x-oss-request-id", "acl-206")],
            valid_body,
        ),
    ])
    .await;

    for expected_status in [204u16, 206] {
        let error = server
            .client
            .get_object_acl("bucket-ok", "k")
            .send()
            .await
            .unwrap_err();
        match error {
            Error::OutcomeUnknown(unknown) => {
                assert_eq!(unknown.operation, oss_native_sdk::Operation::GetObjectAcl);
                assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
                assert_eq!(unknown.http_status, Some(expected_status));
                assert_eq!(
                    unknown.diagnostics.request_id.as_deref(),
                    Some(if expected_status == 204 {
                        "acl-204"
                    } else {
                        "acl-206"
                    })
                );
                assert!(!unknown.may_have_applied);
            }
            other => panic!("expected a decode error for {expected_status}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn get_object_acl_service_error_keeps_request_id_and_ec() {
    let body = r#"<Error><Code>AccessDenied</Code><Message>only the bucket owner can read this ACL</Message><RequestId>acl-request-7</RequestId><EC>0003-00000905</EC></Error>"#;
    let server = mock(vec![response("403 Forbidden", &[], body)]).await;

    let error = server
        .client
        .get_object_acl("bucket-ok", "k")
        .send()
        .await
        .unwrap_err();
    let service = error.service().expect("service error");
    assert!(service.is_access_denied());
    assert_eq!(service.request_id.as_deref(), Some("acl-request-7"));
    assert_eq!(service.ec.as_deref(), Some("0003-00000905"));
    assert!(!error.is_ambiguous_mutation());
}

#[tokio::test]
async fn head_copy_metadata_round_trips_to_signed_copy_replace() {
    let source_etag = "\"SOURCE-ETAG\"";
    let copy_body = r#"<CopyObjectResult><ETag>"COPIED"</ETag><LastModified>2018-12-28T09:41:56.000Z</LastModified></CopyObjectResult>"#;
    let server = mock(vec![
        response(
            "200 OK",
            &[
                ("etag", source_etag),
                ("content-type", "text/plain; charset=utf-8"),
                ("content-language", "zh-CN"),
                ("content-encoding", "gzip"),
                ("content-disposition", "attachment; filename=\"report.txt\""),
                ("cache-control", "max-age=3600, public"),
                ("expires", "Wed, 21 Oct 2037 07:28:00 GMT"),
                ("x-oss-meta-sha256", &"a".repeat(64)),
                ("x-oss-meta-Attempt-Token", "token-1"),
                ("x-oss-storage-class", "Standard"),
                ("x-oss-request-id", "head-replay"),
            ],
            "",
        ),
        ok(&[("x-oss-request-id", "copy-replay")], copy_body),
    ])
    .await;

    let (head, metadata) = server
        .client
        .head_object("bucket-ok", "cold/object.bin")
        .send_with_copy_metadata()
        .await
        .unwrap();
    assert_eq!(
        head.content_type.as_deref(),
        Some("text/plain; charset=utf-8")
    );
    let metadata = metadata.unwrap();
    assert_eq!(
        metadata.content_type.as_deref(),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(metadata.content_language.as_deref(), Some("zh-CN"));
    assert_eq!(metadata.content_encoding.as_deref(), Some("gzip"));
    assert_eq!(
        metadata.content_disposition.as_deref(),
        Some("attachment; filename=\"report.txt\"")
    );
    assert_eq!(
        metadata.cache_control.as_deref(),
        Some("max-age=3600, public")
    );
    assert_eq!(
        metadata.expires.as_deref(),
        Some("Wed, 21 Oct 2037 07:28:00 GMT")
    );
    assert_eq!(
        metadata.metadata.get("sha256").map(String::as_str),
        Some("a".repeat(64).as_str())
    );
    assert_eq!(
        metadata.metadata.get("attempt-token").map(String::as_str),
        Some("token-1")
    );

    server
        .client
        .copy_object(
            "bucket-ok",
            "cold/object.bin",
            "bucket-ok",
            "cold/object.bin",
        )
        .source_etag_match(oss_native_sdk::ETag::new(source_etag))
        .preserve_metadata(metadata)
        .object_acl(ObjectAcl::Private)
        .send()
        .await
        .unwrap();

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    let request = &requests[1];
    assert_eq!(request.method(), "PUT");
    assert_eq!(request.path(), "/bucket-ok/cold/object.bin");
    assert!(request.body.is_empty());
    assert_eq!(request.header("content-length"), Some("0"));
    assert_eq!(
        request.header("x-oss-copy-source"),
        Some("/bucket-ok/cold/object.bin")
    );
    assert_eq!(
        request.header("x-oss-copy-source-if-match"),
        Some(source_etag)
    );
    assert_eq!(request.header("x-oss-metadata-directive"), Some("REPLACE"));
    // The typed ACL is sent explicitly; the default same-key reset is avoided.
    assert_eq!(request.header("x-oss-object-acl"), Some("private"));
    // Exact writable metadata headers are replayed.
    assert_eq!(
        request.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(request.header("content-language"), Some("zh-CN"));
    assert_eq!(request.header("content-encoding"), Some("gzip"));
    assert_eq!(
        request.header("content-disposition"),
        Some("attachment; filename=\"report.txt\"")
    );
    assert_eq!(
        request.header("cache-control"),
        Some("max-age=3600, public")
    );
    assert_eq!(
        request.header("expires"),
        Some("Wed, 21 Oct 2037 07:28:00 GMT")
    );
    assert_eq!(
        request.header("x-oss-meta-sha256"),
        Some("a".repeat(64).as_str())
    );
    assert_eq!(request.header("x-oss-meta-attempt-token"), Some("token-1"));
    // Observation-only or unrepresentable material is never replayed.
    assert!(request.header("x-oss-persistent-headers").is_none());
    assert!(request.header("x-oss-storage-class").is_none());
    assert!(request.header("x-oss-request-id").is_none());
    assert!(request.header("etag").is_none());
    assert!(!request
        .header("authorization")
        .unwrap_or_default()
        .contains("head-replay"));

    // CopyObject is a no-body mutation: content-length is signed as an
    // additional header, and every standard metadata header that is not in the
    // OSS default set is bound by the signature too.
    let signed = sign_with(
        request,
        "PUT",
        "/bucket-ok/cold/object.bin",
        &[
            "cache-control",
            "content-disposition",
            "content-encoding",
            "content-language",
            "content-length",
            "expires",
        ],
    );
    assert_eq!(signed.authorization, request.authorization());
    assert!(signed
        .authorization
        .contains("AdditionalHeaders=cache-control;content-disposition;content-encoding;content-language;content-length;expires"));
    assert!(signed
        .canonical_request
        .contains("x-oss-object-acl:private\n"));
    assert!(signed
        .canonical_request
        .contains("x-oss-metadata-directive:REPLACE\n"));
}

#[tokio::test]
async fn head_unrepresentable_copy_metadata_is_none_and_plain_copy_is_unchanged() {
    // `x-oss-persistent-headers` carries custom headers that CopyObject has no
    // request-header form for; the snapshot must be None rather than partial.
    let server = mock(vec![
        response(
            "200 OK",
            &[
                ("content-type", "text/plain"),
                ("x-oss-persistent-headers", "custom:dmFsdWU="),
            ],
            "",
        ),
        ok(
            &[],
            r#"<CopyObjectResult><ETag>"E"</ETag><LastModified>2018-12-28T09:41:56.000Z</LastModified></CopyObjectResult>"#,
        ),
    ])
    .await;

    let (_head, metadata) = server
        .client
        .head_object("bucket-ok", "k")
        .send_with_copy_metadata()
        .await
        .unwrap();
    assert!(metadata.is_none());

    // A copy that does not opt in keeps the previous behavior: no metadata
    // directive, no standard metadata headers, no ACL header.
    server
        .client
        .copy_object("bucket-ok", "k", "bucket-ok", "k")
        .send()
        .await
        .unwrap();

    let requests = server.requests.lock().unwrap();
    let request = &requests[1];
    assert!(request.header("x-oss-metadata-directive").is_none());
    assert!(request.header("x-oss-object-acl").is_none());
    assert!(request.header("content-type").is_none());
    assert!(request.header("content-language").is_none());
    assert!(request.header("cache-control").is_none());
    assert!(request.header("expires").is_none());
    assert!(request.header("x-oss-meta-custom").is_none());
}

#[tokio::test]
async fn head_copy_metadata_accepts_plaintext_aes256_and_exact_kms_with_signed_head() {
    let copy_body = r#"<CopyObjectResult><ETag>"COPIED"</ETag><LastModified>2018-12-28T09:41:56.000Z</LastModified></CopyObjectResult>"#;
    let max_key_id = "k".repeat(1024);
    let server = mock(vec![
        ok(&[("content-type", "text/plain")], ""),
        ok(
            &[
                ("content-type", "text/plain"),
                ("x-oss-server-side-encryption", "AES256"),
            ],
            "",
        ),
        ok(
            &[
                ("content-type", "text/plain"),
                ("x-oss-server-side-encryption", "KMS"),
                ("x-oss-server-side-encryption-key-id", "kms-key-1"),
            ],
            "",
        ),
        ok(
            &[
                ("content-type", "text/plain"),
                ("x-oss-server-side-encryption", "KMS"),
                ("x-oss-server-side-encryption-key-id", max_key_id.as_str()),
            ],
            "",
        ),
        ok(&[], copy_body),
    ])
    .await;

    let (plain, plain_metadata) = server
        .client
        .head_object("bucket-ok", "k")
        .send_with_copy_metadata()
        .await
        .unwrap();
    assert_eq!(plain.server_side_encryption, None);
    let plain_metadata = plain_metadata.expect("plaintext keeps the replay snapshot");
    assert_eq!(plain_metadata.content_type.as_deref(), Some("text/plain"));

    let (aes, aes_metadata) = server
        .client
        .head_object("bucket-ok", "k")
        .send_with_copy_metadata()
        .await
        .unwrap();
    assert_eq!(
        aes.server_side_encryption,
        Some(oss_native_sdk::ServerSideEncryption::Aes256)
    );
    assert!(aes_metadata.is_some());

    let (kms, kms_metadata) = server
        .client
        .head_object("bucket-ok", "k")
        .send_with_copy_metadata()
        .await
        .unwrap();
    assert_eq!(
        kms.server_side_encryption,
        Some(oss_native_sdk::ServerSideEncryption::Kms {
            key_id: Some("kms-key-1".into())
        })
    );
    let kms_metadata = kms_metadata.expect("KMS with an exact key id keeps the snapshot");

    let (max_kms, max_kms_metadata) = server
        .client
        .head_object("bucket-ok", "k")
        .send_with_copy_metadata()
        .await
        .unwrap();
    assert_eq!(
        max_kms.server_side_encryption,
        Some(oss_native_sdk::ServerSideEncryption::Kms {
            key_id: Some(max_key_id.clone())
        })
    );
    assert!(
        max_kms_metadata.is_some(),
        "a 1024-char exact id is still raw==parsed"
    );

    // Replaying the exact metadata never adds encryption implicitly: the
    // caller must set it explicitly. This keeps the snapshot's contract
    // fail-closed.
    server
        .client
        .copy_object("bucket-ok", "k", "bucket-ok", "k")
        .source_etag_match(oss_native_sdk::ETag::new("\"E\""))
        .preserve_metadata(kms_metadata)
        .send()
        .await
        .unwrap();

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 5);
    for request in &requests[..4] {
        assert_eq!(request.method(), "HEAD");
        assert_eq!(request.path(), "/bucket-ok/k");
        assert!(request.header("content-length").is_none());
        assert!(request.header("x-oss-server-side-encryption").is_none());
        assert!(request
            .header("x-oss-server-side-encryption-key-id")
            .is_none());
        let signed = sign_with(request, "HEAD", request.path(), &[]);
        assert_eq!(signed.authorization, request.authorization());
    }
    let copy = &requests[4];
    assert_eq!(copy.method(), "PUT");
    assert!(copy.header("x-oss-server-side-encryption").is_none());
    assert!(copy.header("x-oss-server-side-encryption-key-id").is_none());
    assert!(copy.header("x-oss-object-acl").is_none());
    assert_eq!(copy.header("x-oss-metadata-directive"), Some("REPLACE"));
}

#[tokio::test]
async fn head_copy_metadata_declines_ambiguous_or_unsupported_encryption() {
    let padded_algorithm = format!("{}AES256", "\u{a0}".repeat(1024));
    let max_key_id = "k".repeat(1024);
    let over_cap_key_id = "k".repeat(1025);
    let cases = vec![
        (
            "orphan key id",
            vec![("x-oss-server-side-encryption-key-id", "kms-key-1")],
        ),
        (
            "AES256 with key id",
            vec![
                ("x-oss-server-side-encryption", "AES256"),
                ("x-oss-server-side-encryption-key-id", "kms-key-1"),
            ],
        ),
        (
            "KMS without key id",
            vec![("x-oss-server-side-encryption", "KMS")],
        ),
        (
            "duplicate algorithm header",
            vec![
                ("x-oss-server-side-encryption", "KMS"),
                ("x-oss-server-side-encryption", "AES256"),
                ("x-oss-server-side-encryption-key-id", "kms-key-1"),
            ],
        ),
        (
            "empty algorithm header",
            vec![("x-oss-server-side-encryption", "")],
        ),
        (
            "empty key id header",
            vec![
                ("x-oss-server-side-encryption", "KMS"),
                ("x-oss-server-side-encryption-key-id", ""),
            ],
        ),
        ("SM4", vec![("x-oss-server-side-encryption", "SM4")]),
        (
            "unknown algorithm",
            vec![("x-oss-server-side-encryption", "custom")],
        ),
        (
            "data encryption present",
            vec![("x-oss-server-side-data-encryption", "SM4")],
        ),
        (
            "empty data encryption",
            vec![("x-oss-server-side-data-encryption", "")],
        ),
        (
            "algorithm raw trim mismatch",
            vec![("x-oss-server-side-encryption", "\u{a0}AES256")],
        ),
        (
            "algorithm raw truncation hides value",
            vec![("x-oss-server-side-encryption", padded_algorithm.as_str())],
        ),
        (
            "KMS id raw trim mismatch",
            vec![
                ("x-oss-server-side-encryption", "KMS"),
                ("x-oss-server-side-encryption-key-id", "\u{a0}key-1\u{a0}"),
            ],
        ),
        (
            "KMS id internal control filtered",
            vec![
                ("x-oss-server-side-encryption", "KMS"),
                ("x-oss-server-side-encryption-key-id", "key-\tid"),
            ],
        ),
        (
            "KMS id over parser cap",
            vec![
                ("x-oss-server-side-encryption", "KMS"),
                (
                    "x-oss-server-side-encryption-key-id",
                    over_cap_key_id.as_str(),
                ),
            ],
        ),
        (
            "valid exact-cap KMS id stays accepted",
            vec![
                ("x-oss-server-side-encryption", "KMS"),
                ("x-oss-server-side-encryption-key-id", max_key_id.as_str()),
            ],
        ),
    ];
    let mut responses = Vec::new();
    for (_, headers) in &cases {
        let mut all = vec![("content-type", "text/plain")];
        all.extend_from_slice(headers);
        responses.push(response("200 OK", &all, ""));
    }
    responses.push(response(
        "200 OK",
        &[
            ("content-type", "text/plain"),
            ("x-oss-server-side-encryption", "AES256"),
            ("x-oss-server-side-encryption-key-id", "kms-key-1"),
        ],
        "",
    ));
    let server = mock(responses).await;

    for (label, _) in &cases {
        let (head, metadata) = server
            .client
            .head_object("bucket-ok", "k")
            .send_with_copy_metadata()
            .await
            .unwrap();
        assert_eq!(head.content_type.as_deref(), Some("text/plain"), "{label}");
        if *label == "valid exact-cap KMS id stays accepted" {
            assert!(metadata.is_some(), "{label}");
        } else {
            assert!(metadata.is_none(), "{label}");
        }
    }

    // Ordinary HEAD is unchanged: it still reports AES256 and drops the
    // meaningless key id. That loss is exactly why the replay snapshot is None.
    let ordinary = server
        .client
        .head_object("bucket-ok", "k")
        .send()
        .await
        .unwrap();
    assert_eq!(
        ordinary.server_side_encryption,
        Some(oss_native_sdk::ServerSideEncryption::Aes256)
    );

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), cases.len() + 1);
    let first = &requests[0];
    let signed = sign_with(first, "HEAD", first.path(), &[]);
    assert_eq!(signed.authorization, first.authorization());
}

#[tokio::test]
async fn copy_object_unknown_acl_is_rejected_before_the_request() {
    let server = mock(vec![]).await;
    let error = server
        .client
        .copy_object("bucket-ok", "dst", "bucket-ok", "src")
        .object_acl(ObjectAcl::Unknown)
        .send()
        .await
        .unwrap_err();
    let invalid = error.invalid_input().expect("local rejection");
    assert_eq!(
        invalid.operation,
        Some(oss_native_sdk::Operation::CopyObject)
    );
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn copy_metadata_replay_never_copies_head_diagnostic_headers() {
    let copy_body = r#"<CopyObjectResult><ETag>"E"</ETag><LastModified>2018-12-28T09:41:56.000Z</LastModified></CopyObjectResult>"#;
    let server = mock(vec![
        response(
            "200 OK",
            &[
                ("content-type", "text/plain"),
                ("x-oss-meta-sha256", "abc"),
                ("x-oss-request-id", "head-source"),
                ("x-oss-storage-class", "Standard"),
                ("x-oss-server-time", "42"),
                ("etag", "\"SOURCE-ETAG\""),
                ("last-modified", "Fri, 24 Feb 2012 06:07:48 GMT"),
            ],
            "",
        ),
        ok(&[], copy_body),
    ])
    .await;

    let (_head, metadata) = server
        .client
        .head_object("bucket-ok", "k")
        .send_with_copy_metadata()
        .await
        .unwrap();
    let metadata = metadata.unwrap();
    assert_eq!(metadata.content_type.as_deref(), Some("text/plain"));
    assert_eq!(
        metadata.metadata.get("sha256").map(String::as_str),
        Some("abc")
    );

    server
        .client
        .copy_object("bucket-ok", "k", "bucket-ok", "k")
        .preserve_metadata(metadata)
        .send()
        .await
        .unwrap();

    let requests = server.requests.lock().unwrap();
    let request = &requests[1];
    // The copy signs with its own credentials. Observation-only headers are
    // never replayed, and no source observation value leaks into the request.
    let copy_authorization = request.authorization();
    assert!(copy_authorization.starts_with("OSS4-HMAC-SHA256 Credential=test-access-key-id/"));
    for source_value in [
        "head-source",
        "SOURCE-ETAG",
        "Fri, 24 Feb 2012 06:07:48 GMT",
    ] {
        assert!(
            !copy_authorization.contains(source_value),
            "source value {source_value:?} leaked into Authorization"
        );
    }
    for name in [
        "x-oss-request-id",
        "x-oss-storage-class",
        "x-oss-server-time",
        "etag",
        "last-modified",
    ] {
        assert!(request.header(name).is_none(), "unexpected {name}");
    }
    assert!(request.header("x-oss-meta-sha256").is_some());
}

#[tokio::test]
async fn copy_object_rejects_unrepresentable_metadata_before_the_request() {
    let server = mock(vec![]).await;
    let metadata = CopyObjectMetadata {
        // An empty user-metadata name cannot form `x-oss-meta-*`.
        metadata: BTreeMap::from([(String::new(), "value".into())]),
        ..CopyObjectMetadata::default()
    };
    let error = server
        .client
        .copy_object("bucket-ok", "dst", "bucket-ok", "src")
        .preserve_metadata(metadata)
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        error.invalid_input().expect("local rejection").operation,
        Some(oss_native_sdk::Operation::CopyObject)
    );
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn copy_object_object_acl_sends_each_documented_value_exactly() {
    let copy_body = r#"<CopyObjectResult><ETag>"E"</ETag><LastModified>2018-12-28T09:41:56.000Z</LastModified></CopyObjectResult>"#;
    let server = mock(vec![
        ok(&[], copy_body),
        ok(&[], copy_body),
        ok(&[], copy_body),
        ok(&[], copy_body),
    ])
    .await;

    for acl in [
        ObjectAcl::Default,
        ObjectAcl::Private,
        ObjectAcl::PublicRead,
        ObjectAcl::PublicReadWrite,
    ] {
        server
            .client
            .copy_object("bucket-ok", "dst", "bucket-ok", "src")
            .object_acl(acl)
            .send()
            .await
            .unwrap();
    }

    let requests = server.requests.lock().unwrap();
    for (request, expected) in
        requests
            .iter()
            .zip(["default", "private", "public-read", "public-read-write"])
    {
        assert_eq!(request.header("x-oss-object-acl"), Some(expected));
        // x-oss-* headers are always bound by the V4 signature.
        let signed = sign_with(request, "PUT", "/bucket-ok/dst", &["content-length"]);
        assert_eq!(signed.authorization, request.authorization());
        assert!(signed
            .canonical_request
            .contains(&format!("x-oss-object-acl:{expected}\n")));
    }
}

#[tokio::test]
async fn head_object_send_shape_is_unchanged() {
    let server = mock(vec![response(
        "200 OK",
        &[("content-type", "text/plain"), ("x-oss-meta-sha256", "abc")],
        "",
    )])
    .await;

    let response: HeadObjectResponse = server
        .client
        .head_object("bucket-ok", "k")
        .send()
        .await
        .unwrap();
    assert_eq!(response.content_type.as_deref(), Some("text/plain"));
    assert_eq!(
        response.metadata.get("sha256").map(String::as_str),
        Some("abc")
    );
    assert_eq!(response.content_length, Some(0));
}

#[tokio::test]
async fn head_single_custom_response_header_fails_closed_without_a_bundle() {
    // The linked Ali OSS example returns custom persistent metadata as
    // individual headers (myheader1: myvalue1). With no
    // x-oss-persistent-headers bundle, the strict allowlist still returns None
    // instead of echoing the unknown header.
    let server = mock(vec![response(
        "200 OK",
        &[("content-type", "text/plain"), ("myheader1", "myvalue1")],
        "",
    )])
    .await;

    let (_head, metadata) = server
        .client
        .head_object("bucket-ok", "k")
        .send_with_copy_metadata()
        .await
        .unwrap();
    assert!(metadata.is_none());
}

#[tokio::test]
async fn copy_object_rejects_case_duplicate_replay_metadata_before_the_request() {
    let server = mock(vec![]).await;
    let metadata = CopyObjectMetadata {
        metadata: BTreeMap::from([
            ("Tag".to_owned(), "one".to_owned()),
            ("tag".to_owned(), "two".to_owned()),
        ]),
        ..CopyObjectMetadata::default()
    };
    let error = server
        .client
        .copy_object("bucket-ok", "dst", "bucket-ok", "src")
        .preserve_metadata(metadata)
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        error.invalid_input().expect("local rejection").operation,
        Some(oss_native_sdk::Operation::CopyObject)
    );
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn copy_object_metadata_modes_reject_mixed_setters_before_the_request() {
    let copy_body = r#"<CopyObjectResult><ETag>"E"</ETag></CopyObjectResult>"#;
    let server = mock(vec![ok(&[], copy_body); 4]).await;
    let client = &server.client;
    let copy = || client.copy_object("bucket-ok", "k", "bucket-ok", "k");
    let snapshot = CopyObjectMetadata {
        content_type: Some("text/plain".into()),
        metadata: BTreeMap::from([("tag".into(), "replayed".into())]),
        ..CopyObjectMetadata::default()
    };

    let mut results = Vec::new();
    for (order, builder) in [
        (
            "preserve then metadata(empty)",
            copy()
                .preserve_metadata(snapshot.clone())
                .metadata(BTreeMap::new()),
        ),
        (
            "metadata(empty) then preserve",
            copy()
                .metadata(BTreeMap::new())
                .preserve_metadata(snapshot.clone()),
        ),
        (
            "preserve then replace_metadata(empty)",
            copy()
                .preserve_metadata(snapshot.clone())
                .replace_metadata(BTreeMap::new()),
        ),
        (
            "replace_metadata(empty) then preserve",
            copy()
                .replace_metadata(BTreeMap::new())
                .preserve_metadata(snapshot),
        ),
    ] {
        results.push((order, builder.send().await));
    }

    let requests = server.requests.lock().unwrap();
    let sent_metadata: Vec<_> = requests
        .iter()
        .map(|request| {
            (
                request.header("x-oss-metadata-directive"),
                request.header("content-type"),
                request.header("x-oss-meta-tag"),
            )
        })
        .collect();
    assert!(requests.is_empty(), "mixed setters sent {sent_metadata:?}");
    for (order, result) in results {
        let error = result.expect_err(order);
        assert_eq!(
            error.invalid_input().and_then(|invalid| invalid.operation),
            Some(oss_native_sdk::Operation::CopyObject),
            "{order}: {error:?}"
        );
    }
}

#[tokio::test]
async fn copy_object_metadata_modes_keep_last_setter_within_each_mode() {
    let copy_body = r#"<CopyObjectResult><ETag>"E"</ETag></CopyObjectResult>"#;
    let server = mock(vec![ok(&[], copy_body); 2]).await;
    let client = &server.client;
    let copy = || client.copy_object("bucket-ok", "k", "bucket-ok", "k");

    copy()
        .replace_metadata(BTreeMap::from([("tag".into(), "legacy".into())]))
        .metadata(BTreeMap::new())
        .send()
        .await
        .unwrap();
    copy()
        .preserve_metadata(CopyObjectMetadata {
            content_type: Some("text/plain".into()),
            metadata: BTreeMap::from([("tag".into(), "old".into())]),
            ..CopyObjectMetadata::default()
        })
        .preserve_metadata(CopyObjectMetadata {
            metadata: BTreeMap::from([("tag".into(), "new".into())]),
            ..CopyObjectMetadata::default()
        })
        .send()
        .await
        .unwrap();

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].header("x-oss-metadata-directive"), None);
    assert_eq!(requests[0].header("x-oss-meta-tag"), None);
    assert_eq!(
        requests[1].header("x-oss-metadata-directive"),
        Some("REPLACE")
    );
    assert_eq!(requests[1].header("content-type"), None);
    assert_eq!(requests[1].header("x-oss-meta-tag"), Some("new"));
}

#[tokio::test]
async fn legacy_copy_metadata_path_is_unchanged_by_replay_validation() {
    // The replay-only empty-name check must not tighten the existing
    // `replace_metadata` behavior.
    let copy_body = r#"<CopyObjectResult><ETag>"E"</ETag><LastModified>2018-12-28T09:41:56.000Z</LastModified></CopyObjectResult>"#;
    let server = mock(vec![ok(&[], copy_body)]).await;
    let metadata = BTreeMap::from([(String::new(), "legacy".to_owned())]);
    server
        .client
        .copy_object("bucket-ok", "dst", "bucket-ok", "src")
        .replace_metadata(metadata)
        .send()
        .await
        .unwrap();

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].header("x-oss-meta-"), Some("legacy"));
    assert_eq!(
        requests[0].header("x-oss-metadata-directive"),
        Some("REPLACE")
    );
}

#[tokio::test]
async fn get_object_meta_sends_object_meta_subresource_and_version_and_parses_headers() {
    let server = mock(vec![
        response(
            "200 OK",
            &[
                ("etag", "\"1CF5A685959CA2ED8DE6E5F8ACC2\""),
                ("content-length", "119914"),
                ("last-modified", "Tue, 09 Apr 2019 06:24:00 GMT"),
                ("x-oss-version-id", "CAEQ+abc/def="),
                ("x-oss-transition-time", "Tue, 23 Apr 2024 07:21:42 GMT"),
                ("x-oss-last-access-time", "Thu, 14 Oct 2021 11:49:05 GMT"),
                ("x-oss-sealed-time", "Sat, 11 Oct 2025 06:41:42 GMT"),
                ("x-oss-request-id", "meta-1"),
            ],
            "",
        ),
        response(
            "200 OK",
            &[
                ("etag", "\"CURRENT\""),
                ("content-length", "7"),
                ("x-oss-request-id", "meta-2"),
            ],
            "",
        ),
    ])
    .await;

    let meta = server
        .client
        .get_object_meta("test-bucket", "dir/a b+%.txt")
        .version_id("CAEQ+abc/def=")
        .send()
        .await
        .unwrap();
    assert_eq!(meta.content_length, Some(119914));
    assert_eq!(
        meta.etag.as_ref().map(|etag| etag.as_str()),
        Some("\"1CF5A685959CA2ED8DE6E5F8ACC2\"")
    );
    assert_eq!(
        meta.last_modified.as_deref(),
        Some("Tue, 09 Apr 2019 06:24:00 GMT")
    );
    assert_eq!(meta.version_id.as_deref(), Some("CAEQ+abc/def="));
    assert_eq!(
        meta.transition_time.as_deref(),
        Some("Tue, 23 Apr 2024 07:21:42 GMT")
    );
    assert_eq!(
        meta.last_access_time.as_deref(),
        Some("Thu, 14 Oct 2021 11:49:05 GMT")
    );
    assert_eq!(
        meta.sealed_time.as_deref(),
        Some("Sat, 11 Oct 2025 06:41:42 GMT")
    );
    assert_eq!(meta.diagnostics.request_id.as_deref(), Some("meta-1"));

    // Absent versionId means the current version; objectMeta is still a bare,
    // signed subresource (no `=`).
    let current = server
        .client
        .get_object_meta("test-bucket", "current")
        .send()
        .await
        .unwrap();
    assert_eq!(current.content_length, Some(7));
    assert!(current.version_id.is_none());

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method(), "HEAD");
    assert_eq!(
        requests[0].path(),
        "/test-bucket/dir/a%20b%2B%25.txt?objectMeta&versionId=CAEQ%2Babc%2Fdef%3D"
    );
    let signed = sign_with(
        &requests[0],
        "HEAD",
        "/test-bucket/dir/a%20b%2B%25.txt",
        &[],
    );
    assert_eq!(signed.authorization, requests[0].authorization());

    assert_eq!(requests[1].method(), "HEAD");
    assert_eq!(requests[1].path(), "/test-bucket/current?objectMeta");
    let signed = sign_with(&requests[1], "HEAD", "/test-bucket/current", &[]);
    assert_eq!(signed.authorization, requests[1].authorization());
}

#[tokio::test]
async fn get_object_meta_rejects_invalid_version_ids_and_keeps_read_errors_unambiguous() {
    let server = mock(vec![response(
        "404 Not Found",
        &[
            ("x-oss-request-id", "meta-missing"),
            ("x-oss-ec", "0016-00000502"),
        ],
        "",
    )])
    .await;

    assert!(matches!(
        server
            .client
            .get_object_meta("test-bucket", "missing")
            .version_id("")
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        server
            .client
            .get_object_meta("test-bucket", "missing")
            .version_id("bad\nid")
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(server.requests.lock().unwrap().is_empty());

    let error = server
        .client
        .get_object_meta("test-bucket", "missing")
        .send()
        .await
        .unwrap_err();
    let service = error.service().expect("service error");
    assert_eq!(service.http_status, 404);
    assert!(service.is_not_found());
    assert_eq!(service.request_id.as_deref(), Some("meta-missing"));
    assert!(!error.is_ambiguous_mutation());
}

#[tokio::test]
async fn get_object_meta_tolerates_invalid_numeric_and_etag_fields() {
    let server = mock(vec![response(
        "200 OK",
        &[
            ("etag", " "),
            ("content-length", "not-a-number"),
            ("x-oss-request-id", "meta-invalid"),
        ],
        "",
    )])
    .await;

    let meta = server
        .client
        .get_object_meta("test-bucket", "invalid-fields")
        .send()
        .await
        .unwrap();
    assert!(meta.content_length.is_none());
    assert!(meta.etag.is_none());
    assert_eq!(meta.diagnostics.request_id.as_deref(), Some("meta-invalid"));
}

#[tokio::test]
async fn list_objects_v1_sends_marker_filters_and_decodes_keys() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Name>test-bucket</Name>
  <Prefix>dir%2F%E4%B8%AD%E6%96%87%20</Prefix>
  <Marker>dir%2Fold%20key</Marker>
  <NextMarker>dir%2F%E4%B8%AD%E6%96%87%20next%2Bkey</NextMarker>
  <MaxKeys>2</MaxKeys>
  <Delimiter>%2F</Delimiter>
  <EncodingType>url</EncodingType>
  <IsTruncated>true</IsTruncated>
  <Contents>
    <Key>dir%2F%E4%B8%AD%E6%96%87%20a%2Bb%20c.txt</Key>
    <LastModified>2024-01-02T03:04:05.000Z</LastModified>
    <ETag>"ETAG1"</ETag>
    <Type>Normal</Type>
    <Size>42</Size>
    <StorageClass>ColdArchive</StorageClass>
    <RestoreInfo>ongoing-request="true"</RestoreInfo>
  </Contents>
  <Contents>
    <Key>dir%2F%E4%B8%AD%E6%96%87%20raw+plus</Key>
    <Size>0</Size>
    <StorageClass>Standard</StorageClass>
  </Contents>
  <CommonPrefixes>
    <Prefix>dir%2F%E4%B8%AD%E6%96%87%20sub%2F</Prefix>
  </CommonPrefixes>
</ListBucketResult>"#;
    let server = mock(vec![ok(&[("x-oss-request-id", "v1-list")], body)]).await;

    let listed = server
        .client
        .list_objects("test-bucket")
        .prefix("dir/中文 ")
        .marker("dir/old key")
        .delimiter("/")
        .max_keys(2)
        .send()
        .await
        .unwrap();

    assert_eq!(listed.bucket, "test-bucket");
    assert_eq!(listed.prefix.as_deref(), Some("dir/中文 "));
    assert_eq!(listed.marker.as_deref(), Some("dir/old key"));
    assert_eq!(listed.next_marker.as_deref(), Some("dir/中文 next+key"));
    assert_eq!(listed.delimiter.as_deref(), Some("/"));
    assert_eq!(listed.max_keys, 2);
    assert!(listed.is_truncated);
    assert!(listed.has_more());
    assert_eq!(listed.objects.len(), 2);
    assert_eq!(listed.objects[0].key, "dir/中文 a+b c.txt");
    assert_eq!(listed.objects[0].size, Some(42));
    assert_eq!(
        listed.objects[0].storage_class,
        Some(StorageClass::ColdArchive)
    );
    assert_eq!(
        listed.objects[0].restore_info.as_ref().unwrap().state,
        RestoreState::InProgress
    );
    // A literal `+` in an encoding-type=url body stays a plus, not a space.
    assert_eq!(listed.objects[1].key, "dir/中文 raw+plus");
    assert_eq!(listed.common_prefixes, vec!["dir/中文 sub/".to_owned()]);
    assert_eq!(listed.diagnostics.request_id.as_deref(), Some("v1-list"));

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.method(), "GET");
    assert_eq!(
        request.path(),
        "/test-bucket/?delimiter=%2F&encoding-type=url&marker=dir%2Fold%20key&max-keys=2&prefix=dir%2F%E4%B8%AD%E6%96%87%20"
    );
    let signed = sign_with(request, "GET", "/test-bucket/", &[]);
    assert_eq!(signed.authorization, request.authorization());
}

#[tokio::test]
async fn list_objects_v1_empty_last_page_and_invalid_filters() {
    let body = r#"<ListBucketResult><Name>test-bucket</Name><Marker>last</Marker><MaxKeys>2</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>"#;
    let server = mock(vec![ok(&[], body)]).await;

    let listed = server
        .client
        .list_objects("test-bucket")
        .marker("last")
        .max_keys(2)
        .send()
        .await
        .unwrap();
    assert!(listed.objects.is_empty());
    assert!(listed.common_prefixes.is_empty());
    assert!(!listed.has_more());
    assert!(listed.next_marker.is_none());
    assert_eq!(listed.marker.as_deref(), Some("last"));

    let client = &server.client;
    assert!(matches!(
        client.list_objects("test-bucket").max_keys(0).send().await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client
            .list_objects("test-bucket")
            .max_keys(1001)
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client
            .list_objects("test-bucket")
            .prefix("/leading")
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client.list_objects("test-bucket").marker("").send().await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client
            .list_objects("test-bucket")
            .delimiter("")
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn list_object_versions_preserves_delete_markers_and_round_trips_both_cursors() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListVersionsResult>
  <Name>test-bucket</Name>
  <Prefix>dir%2F</Prefix>
  <KeyMarker>dir%2Fold%20key</KeyMarker>
  <VersionIdMarker>ver+1/=</VersionIdMarker>
  <NextKeyMarker>dir%2Fnext%20key</NextKeyMarker>
  <NextVersionIdMarker>next+id/=</NextVersionIdMarker>
  <MaxKeys>2</MaxKeys>
  <Delimiter>%2F</Delimiter>
  <EncodingType>url</EncodingType>
  <IsTruncated>true</IsTruncated>
  <Version>
    <Key>dir%2Fa%20b%2Bc.txt</Key>
    <VersionId>CAEQ+abc/def=</VersionId>
    <IsLatest>true</IsLatest>
    <LastModified>2024-01-02T03:04:05.000Z</LastModified>
    <ETag>"ETAG1"</ETag>
    <Type>Normal</Type>
    <Size>42</Size>
    <StorageClass>ColdArchive</StorageClass>
    <RestoreInfo>ongoing-request="true"</RestoreInfo>
  </Version>
  <DeleteMarker>
    <Key>dir%2Fa%20b%2Bc.txt</Key>
    <VersionId>DM+1/=</VersionId>
    <IsLatest>false</IsLatest>
    <LastModified>2024-01-02T03:04:06.000Z</LastModified>
  </DeleteMarker>
  <Version>
    <Key>dir%2Fa%20b%2Bc.txt</Key>
    <VersionId>CAEQ-old</VersionId>
    <IsLatest>false</IsLatest>
    <Size>10</Size>
  </Version>
  <CommonPrefixes>
    <Prefix>dir%2Fsub%2F</Prefix>
  </CommonPrefixes>
</ListVersionsResult>"#;
    let last = r#"<ListVersionsResult><Name>test-bucket</Name><MaxKeys>100</MaxKeys><IsTruncated>false</IsTruncated></ListVersionsResult>"#;
    let server = mock(vec![ok(&[], body), ok(&[], last)]).await;

    let listed = server
        .client
        .list_object_versions("test-bucket")
        .prefix("dir/")
        .key_marker("dir/old key")
        .version_id_marker("ver+1/=")
        .delimiter("/")
        .max_keys(2)
        .send()
        .await
        .unwrap();

    assert_eq!(listed.bucket, "test-bucket");
    assert_eq!(listed.prefix.as_deref(), Some("dir/"));
    assert_eq!(listed.key_marker.as_deref(), Some("dir/old key"));
    // Version ids and version-id markers are not part of encoding-type=url.
    assert_eq!(listed.version_id_marker.as_deref(), Some("ver+1/="));
    assert_eq!(listed.next_key_marker.as_deref(), Some("dir/next key"));
    assert_eq!(listed.next_version_id_marker.as_deref(), Some("next+id/="));
    assert!(listed.has_more());
    assert_eq!(listed.entries.len(), 3);

    match &listed.entries[0] {
        ObjectVersionEntry::Version(version) => {
            assert_eq!(version.key, "dir/a b+c.txt");
            assert_eq!(version.version_id.as_deref(), Some("CAEQ+abc/def="));
            assert_eq!(version.is_latest, Some(true));
            assert_eq!(
                version.etag.as_ref().map(|etag| etag.as_str()),
                Some("\"ETAG1\"")
            );
            assert_eq!(version.size, Some(42));
            assert_eq!(version.storage_class, Some(StorageClass::ColdArchive));
            assert_eq!(
                version.restore_info.as_ref().unwrap().state,
                RestoreState::InProgress
            );
        }
        other => panic!("expected a version entry, got {other:?}"),
    }
    assert!(!listed.entries[0].is_delete_marker());
    assert_eq!(listed.entries[0].version_id(), Some("CAEQ+abc/def="));

    match &listed.entries[1] {
        ObjectVersionEntry::DeleteMarker(marker) => {
            assert_eq!(marker.key, "dir/a b+c.txt");
            assert_eq!(marker.version_id.as_deref(), Some("DM+1/="));
            assert_eq!(marker.is_latest, Some(false));
            assert_eq!(
                marker.last_modified.as_deref(),
                Some("2024-01-02T03:04:06.000Z")
            );
        }
        other => panic!("expected a delete marker, got {other:?}"),
    }
    assert!(listed.entries[1].is_delete_marker());
    assert_eq!(listed.entries[1].version_id(), Some("DM+1/="));

    match &listed.entries[2] {
        ObjectVersionEntry::Version(version) => {
            assert_eq!(version.version_id.as_deref(), Some("CAEQ-old"));
            assert_eq!(version.size, Some(10));
            assert!(version.etag.is_none());
            assert!(version.storage_class.is_none());
        }
        other => panic!("expected a version entry, got {other:?}"),
    }
    assert_eq!(listed.common_prefixes, vec!["dir/sub/".to_owned()]);

    {
        let requests = server.requests.lock().unwrap();
        let request = &requests[0];
        assert_eq!(
            request.path(),
            "/test-bucket/?delimiter=%2F&encoding-type=url&key-marker=dir%2Fold%20key&max-keys=2&prefix=dir%2F&version-id-marker=ver%2B1%2F%3D&versions"
        );
        let signed = sign_with(request, "GET", "/test-bucket/", &[]);
        assert_eq!(signed.authorization, request.authorization());
    }

    // Continue with both explicit cursors; the final page is empty.
    let next_key = listed.next_key_marker.clone().unwrap();
    let next_version = listed.next_version_id_marker.clone().unwrap();
    let last_page = server
        .client
        .list_object_versions("test-bucket")
        .key_marker(next_key)
        .version_id_marker(next_version)
        .send()
        .await
        .unwrap();
    assert!(last_page.entries.is_empty());
    assert!(!last_page.has_more());
    assert!(last_page.next_key_marker.is_none());

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].path(),
        "/test-bucket/?encoding-type=url&key-marker=dir%2Fnext%20key&max-keys=100&version-id-marker=next%2Bid%2F%3D&versions"
    );
    let signed = sign_with(&requests[1], "GET", "/test-bucket/", &[]);
    assert_eq!(signed.authorization, requests[1].authorization());
}

#[tokio::test]
async fn list_object_versions_requires_key_marker_with_version_id_marker() {
    let server = mock(vec![]).await;
    let client = &server.client;

    assert!(matches!(
        client
            .list_object_versions("test-bucket")
            .version_id_marker("v1")
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client
            .list_object_versions("test-bucket")
            .key_marker("")
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client
            .list_object_versions("test-bucket")
            .key_marker("k")
            .version_id_marker("bad\nid")
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client
            .list_object_versions("test-bucket")
            .max_keys(0)
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client
            .list_object_versions("test-bucket")
            .max_keys(1001)
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client
            .list_object_versions("test-bucket")
            .prefix("/leading")
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn list_object_versions_rejects_an_entry_without_a_key() {
    let body = r#"<ListVersionsResult><Name>test-bucket</Name><Version><VersionId>v1</VersionId></Version></ListVersionsResult>"#;
    let server = mock(vec![ok(&[], body)]).await;

    let error = server
        .client
        .list_object_versions("test-bucket")
        .send()
        .await
        .unwrap_err();
    let unknown = error.unknown().expect("decode outcome");
    assert_eq!(
        unknown.operation,
        oss_native_sdk::Operation::ListObjectVersions
    );
    assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
    assert!(!unknown.may_have_applied);
}

#[tokio::test]
async fn list_objects_v1_rejects_an_entry_without_a_key() {
    let body = r#"<ListBucketResult><Name>test-bucket</Name><Contents><Size>1</Size></Contents></ListBucketResult>"#;
    let server = mock(vec![ok(&[], body)]).await;

    let error = server
        .client
        .list_objects("test-bucket")
        .send()
        .await
        .unwrap_err();
    let unknown = error.unknown().expect("decode outcome");
    assert_eq!(unknown.operation, oss_native_sdk::Operation::ListObjects);
    assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
    assert!(!unknown.may_have_applied);
}

#[tokio::test]
async fn list_objects_v1_malformed_truncation_is_a_decode_error() {
    let missing =
        r#"<ListBucketResult><Name>test-bucket</Name><MaxKeys>100</MaxKeys></ListBucketResult>"#;
    let invalid = r#"<ListBucketResult><Name>test-bucket</Name><IsTruncated>maybe</IsTruncated></ListBucketResult>"#;
    let no_cursor = r#"<ListBucketResult><Name>test-bucket</Name><IsTruncated>true</IsTruncated></ListBucketResult>"#;
    let empty_cursor = r#"<ListBucketResult><Name>test-bucket</Name><IsTruncated>true</IsTruncated><NextMarker></NextMarker></ListBucketResult>"#;
    let server = mock(vec![
        ok(&[], missing),
        ok(&[], invalid),
        ok(&[], no_cursor),
        ok(&[], empty_cursor),
    ])
    .await;

    for body in [missing, invalid, no_cursor, empty_cursor] {
        let error = server
            .client
            .list_objects("test-bucket")
            .send()
            .await
            .unwrap_err();
        let unknown = error.unknown().expect("decode outcome");
        assert_eq!(unknown.operation, oss_native_sdk::Operation::ListObjects);
        assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
        assert!(!unknown.may_have_applied);
        assert!(!body.is_empty());
    }
    assert_eq!(server.requests.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn list_object_versions_malformed_truncation_is_a_decode_error() {
    let missing = r#"<ListVersionsResult><Name>test-bucket</Name><MaxKeys>100</MaxKeys></ListVersionsResult>"#;
    let invalid = r#"<ListVersionsResult><Name>test-bucket</Name><IsTruncated>maybe</IsTruncated></ListVersionsResult>"#;
    let no_cursor = r#"<ListVersionsResult><Name>test-bucket</Name><IsTruncated>true</IsTruncated></ListVersionsResult>"#;
    let empty_cursor = r#"<ListVersionsResult><Name>test-bucket</Name><IsTruncated>true</IsTruncated><NextKeyMarker></NextKeyMarker></ListVersionsResult>"#;
    let server = mock(vec![
        ok(&[], missing),
        ok(&[], invalid),
        ok(&[], no_cursor),
        ok(&[], empty_cursor),
    ])
    .await;

    for _ in 0..4 {
        let error = server
            .client
            .list_object_versions("test-bucket")
            .send()
            .await
            .unwrap_err();
        let unknown = error.unknown().expect("decode outcome");
        assert_eq!(
            unknown.operation,
            oss_native_sdk::Operation::ListObjectVersions
        );
        assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
        assert!(!unknown.may_have_applied);
    }
    assert_eq!(server.requests.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn list_object_versions_grouped_prefix_page_resumes_with_key_marker_only() {
    // A truncated page that ends on a grouped CommonPrefixes entry has no
    // version id to resume from: NextVersionIdMarker is empty. That is a valid
    // page, and the caller must be able to resume with the key marker alone.
    let grouped = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListVersionsResult>
  <Name>test-bucket</Name>
  <Prefix>dir%2F</Prefix>
  <KeyMarker></KeyMarker>
  <VersionIdMarker></VersionIdMarker>
  <NextKeyMarker>dir%2Fsub%2F</NextKeyMarker>
  <NextVersionIdMarker></NextVersionIdMarker>
  <MaxKeys>1</MaxKeys>
  <Delimiter>%2F</Delimiter>
  <EncodingType>url</EncodingType>
  <IsTruncated>true</IsTruncated>
  <CommonPrefixes>
    <Prefix>dir%2Fsub%2F</Prefix>
  </CommonPrefixes>
</ListVersionsResult>"#;
    let last = r#"<ListVersionsResult><Name>test-bucket</Name><MaxKeys>100</MaxKeys><IsTruncated>false</IsTruncated></ListVersionsResult>"#;
    let server = mock(vec![ok(&[], grouped), ok(&[], last)]).await;

    let page = server
        .client
        .list_object_versions("test-bucket")
        .prefix("dir/")
        .delimiter("/")
        .max_keys(1)
        .send()
        .await
        .unwrap();
    assert!(page.has_more());
    assert_eq!(page.next_key_marker.as_deref(), Some("dir/sub/"));
    assert!(page.next_version_id_marker.is_none());
    assert!(page.version_id_marker.is_none());
    assert!(page.entries.is_empty());
    assert_eq!(page.common_prefixes, vec!["dir/sub/".to_owned()]);

    let next_key = page.next_key_marker.clone().unwrap();
    let final_page = server
        .client
        .list_object_versions("test-bucket")
        .key_marker(next_key)
        .send()
        .await
        .unwrap();
    assert!(!final_page.has_more());
    assert!(final_page.entries.is_empty());

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].path(),
        "/test-bucket/?delimiter=%2F&encoding-type=url&max-keys=1&prefix=dir%2F&versions"
    );
    // Key-only resume: no version-id-marker is invented from an empty value.
    assert_eq!(
        requests[1].path(),
        "/test-bucket/?encoding-type=url&key-marker=dir%2Fsub%2F&max-keys=100&versions"
    );
}

#[tokio::test]
async fn list_objects_v1_round_trips_xml_inexpressible_filters_and_decodes_once() {
    // `%252F` encodes a literal `%2F`: one URL decode yields `%2F`, a second
    // would yield `/`. `%01` is a control character XML 1.0 cannot carry
    // literally; the official contract says encoding-type=url handles it.
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Name>test-bucket</Name>
  <Prefix>ctl%01%252F</Prefix>
  <Marker>mark%01%252F</Marker>
  <MaxKeys>100</MaxKeys>
  <Delimiter>%01</Delimiter>
  <EncodingType>url</EncodingType>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>ctl%01%252Fa.txt</Key>
    <Size>1</Size>
  </Contents>
</ListBucketResult>"#;
    let server = mock(vec![ok(&[], body)]).await;

    let listed = server
        .client
        .list_objects("test-bucket")
        .prefix("ctl\u{1}%2F")
        .marker("mark\u{1}%2F")
        .delimiter("\u{1}")
        .send()
        .await
        .unwrap();

    assert_eq!(listed.prefix.as_deref(), Some("ctl\u{1}%2F"));
    assert_eq!(listed.marker.as_deref(), Some("mark\u{1}%2F"));
    assert_eq!(listed.delimiter.as_deref(), Some("\u{1}"));
    assert_eq!(listed.objects[0].key, "ctl\u{1}%2Fa.txt");
    assert!(!listed.has_more());

    let requests = server.requests.lock().unwrap();
    assert_eq!(
        requests[0].path(),
        "/test-bucket/?delimiter=%01&encoding-type=url&marker=mark%01%252F&max-keys=100&prefix=ctl%01%252F"
    );
    let signed = sign_with(&requests[0], "GET", "/test-bucket/", &[]);
    assert_eq!(signed.authorization, requests[0].authorization());
}

#[tokio::test]
async fn list_object_versions_round_trips_xml_inexpressible_filters_and_decodes_once() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListVersionsResult>
  <Name>test-bucket</Name>
  <Prefix>ctl%01%252F</Prefix>
  <KeyMarker>mark%01%252F</KeyMarker>
  <VersionIdMarker></VersionIdMarker>
  <NextKeyMarker></NextKeyMarker>
  <NextVersionIdMarker></NextVersionIdMarker>
  <MaxKeys>100</MaxKeys>
  <Delimiter>%01</Delimiter>
  <EncodingType>url</EncodingType>
  <IsTruncated>false</IsTruncated>
  <Version>
    <Key>ctl%01%252Fa.txt</Key>
    <VersionId>CAEQ+abc/def=</VersionId>
    <IsLatest>true</IsLatest>
    <Size>1</Size>
    <StorageClass>Standard</StorageClass>
  </Version>
</ListVersionsResult>"#;
    let server = mock(vec![ok(&[], body)]).await;

    let listed = server
        .client
        .list_object_versions("test-bucket")
        .prefix("ctl\u{1}%2F")
        .key_marker("mark\u{1}%2F")
        .delimiter("\u{1}")
        .send()
        .await
        .unwrap();

    assert_eq!(listed.prefix.as_deref(), Some("ctl\u{1}%2F"));
    assert_eq!(listed.key_marker.as_deref(), Some("mark\u{1}%2F"));
    assert_eq!(listed.delimiter.as_deref(), Some("\u{1}"));
    assert!(listed.version_id_marker.is_none());
    assert_eq!(listed.entries.len(), 1);
    assert_eq!(listed.entries[0].key(), "ctl\u{1}%2Fa.txt");
    assert!(!listed.has_more());

    let requests = server.requests.lock().unwrap();
    assert_eq!(
        requests[0].path(),
        "/test-bucket/?delimiter=%01&encoding-type=url&key-marker=mark%01%252F&max-keys=100&prefix=ctl%01%252F&versions"
    );
    let signed = sign_with(&requests[0], "GET", "/test-bucket/", &[]);
    assert_eq!(signed.authorization, requests[0].authorization());
}

#[tokio::test]
async fn list_object_versions_recognizes_uppercase_standard_storage_class() {
    // The official never-versioned REST example (and the Go SDK fixture) uses
    // the S3-compatible uppercase `STANDARD`; versioned examples use `Standard`.
    let body = r#"<ListVersionsResult>
  <Name>test-bucket</Name>
  <MaxKeys>100</MaxKeys>
  <IsTruncated>false</IsTruncated>
  <Version>
    <Key>example-object-1.jpg</Key>
    <VersionId></VersionId>
    <IsLatest>true</IsLatest>
    <Size>20</Size>
    <StorageClass>STANDARD</StorageClass>
  </Version>
  <Version>
    <Key>example-object-2.jpg</Key>
    <VersionId></VersionId>
    <IsLatest>true</IsLatest>
    <Size>20</Size>
    <StorageClass>Standard</StorageClass>
  </Version>
  <Version>
    <Key>example-object-3.jpg</Key>
    <VersionId></VersionId>
    <IsLatest>true</IsLatest>
    <Size>20</Size>
    <StorageClass>STANDARD_IA</StorageClass>
  </Version>
</ListVersionsResult>"#;
    let server = mock(vec![ok(&[], body)]).await;

    let listed = server
        .client
        .list_object_versions("test-bucket")
        .send()
        .await
        .unwrap();
    let classes: Vec<Option<StorageClass>> = listed
        .entries
        .iter()
        .map(|entry| match entry {
            ObjectVersionEntry::Version(version) => version.storage_class,
            ObjectVersionEntry::DeleteMarker(_) => None,
        })
        .collect();
    assert_eq!(
        classes,
        vec![
            Some(StorageClass::Standard),
            Some(StorageClass::Standard),
            Some(StorageClass::Unknown),
        ]
    );
    assert_eq!(listed.entries[0].version_id(), None);
}

#[tokio::test]
async fn upload_part_copy_sends_source_range_version_and_parses_copy_part_result() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<CopyPartResult>
  <LastModified>2019-04-09T07:01:56.000Z</LastModified>
  <ETag>"25A9F4ABFCC05743DF6E2C886C56****"</ETag>
</CopyPartResult>"#;
    let server = mock(vec![ok(
        &[
            ("content-range", "bytes 0-9/44"),
            ("x-oss-copy-source-version-id", "CAEQ+source/v="),
            ("x-oss-request-id", "part-copy-1"),
        ],
        body,
    )])
    .await;

    let copied = server
        .client
        .upload_part_copy(
            "test-bucket",
            "dst/multi part.bin",
            "upload-id-1",
            2,
            "source-bucket",
            "src/a b+c%",
        )
        .source_version_id("CAEQ+source/v=")
        .source_range(0, Some(9))
        .source_etag_match(oss_native_sdk::ETag::new("\"SRC\""))
        .send()
        .await
        .unwrap();
    assert_eq!(copied.part_number, 2);
    assert_eq!(
        copied.etag.unwrap().as_str(),
        "\"25A9F4ABFCC05743DF6E2C886C56****\""
    );
    assert_eq!(
        copied.last_modified.as_deref(),
        Some("2019-04-09T07:01:56.000Z")
    );
    assert_eq!(copied.source_version_id.as_deref(), Some("CAEQ+source/v="));
    assert_eq!(
        copied.diagnostics.request_id.as_deref(),
        Some("part-copy-1")
    );

    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    assert_eq!(request.method(), "PUT");
    assert_eq!(
        request.path(),
        "/test-bucket/dst/multi%20part.bin?partNumber=2&uploadId=upload-id-1"
    );
    assert_eq!(
        request.header("x-oss-copy-source"),
        Some("/source-bucket/src/a%20b%2Bc%25?versionId=CAEQ+source/v=")
    );
    assert_eq!(request.header("x-oss-copy-source-range"), Some("bytes=0-9"));
    assert_eq!(
        request.header("x-oss-copy-source-if-match"),
        Some("\"SRC\"")
    );
    assert_eq!(request.header("content-length"), Some("0"));
    assert!(request.body.is_empty());
    let signed = sign_with(
        request,
        "PUT",
        "/test-bucket/dst/multi%20part.bin",
        &["content-length"],
    );
    assert_eq!(signed.authorization, request.authorization());
}

fn copy_part_result(etag: &str) -> String {
    format!("<CopyPartResult><LastModified>2019-04-09T07:01:56.000Z</LastModified><ETag>{etag}</ETag></CopyPartResult>")
}

#[tokio::test]
async fn upload_part_copy_requires_exact_content_range_echo_for_every_served_range() {
    let body = copy_part_result("\"PARTETAG\"");
    let headers = |range: Option<&'static str>| {
        let mut headers = vec![("x-oss-request-id", "part-copy-range")];
        if let Some(range) = range {
            headers.push(("content-range", range));
        }
        headers
    };
    let server = mock(vec![
        ok(&headers(Some("bytes 0-9/44")), &body),
        ok(&headers(Some("bytes 0-8/44")), &body),
        ok(&headers(None), &body),
        ok(&headers(Some("bytes 0-9")), &body),
        ok(&headers(Some("bytes 0-44/44")), &body),
        ok(&headers(Some("garbage")), &body),
        ok(&headers(Some("bytes 10-43/44")), &body),
        ok(&headers(Some("bytes 10-42/44")), &body),
    ])
    .await;

    macro_rules! assert_decode_unknown {
        ($call:expr, $needle:literal) => {{
            let error = $call.await.unwrap_err();
            let unknown = error.unknown().expect("decode error");
            assert_eq!(unknown.operation, oss_native_sdk::Operation::UploadPartCopy);
            assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
            assert_eq!(unknown.http_status, Some(200));
            assert!(unknown.may_have_applied);
            assert!(
                unknown.detail.contains($needle),
                "detail {:?} lacks {:?}",
                unknown.detail,
                $needle
            );
        }};
    }

    let copied = server
        .client
        .upload_part_copy("bucket-ok", "dst", "upload", 1, "src", "object")
        .source_range(0, Some(9))
        .send()
        .await
        .unwrap();
    assert_eq!(copied.etag.unwrap().as_str(), "\"PARTETAG\"");

    assert_decode_unknown!(
        server
            .client
            .upload_part_copy("bucket-ok", "dst", "upload", 1, "src", "object")
            .source_range(0, Some(9))
            .send(),
        "does not echo"
    );
    // OSS may silently copy the whole object and omit Content-Range.
    assert_decode_unknown!(
        server
            .client
            .upload_part_copy("bucket-ok", "dst", "upload", 1, "src", "object")
            .source_range(0, Some(9))
            .send(),
        "missing Content-Range"
    );
    // Missing total, end outside total, and a non-numeric header.
    for _ in 0..3 {
        assert_decode_unknown!(
            server
                .client
                .upload_part_copy("bucket-ok", "dst", "upload", 1, "src", "object")
                .source_range(0, Some(9))
                .send(),
            "malformed Content-Range"
        );
    }

    let open_ended = server
        .client
        .upload_part_copy("bucket-ok", "dst", "upload", 1, "src", "object")
        .source_range(10, None)
        .send()
        .await
        .unwrap();
    assert_eq!(open_ended.etag.unwrap().as_str(), "\"PARTETAG\"");

    // Open-ended echo must end at total - 1.
    assert_decode_unknown!(
        server
            .client
            .upload_part_copy("bucket-ok", "dst", "upload", 1, "src", "object")
            .source_range(10, None)
            .send(),
        "does not echo"
    );

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 8);
}

#[tokio::test]
async fn upload_part_copy_rejects_ambiguous_raw_content_range() {
    let body = copy_part_result("\"PARTETAG\"");
    for headers in [
        &[("content-range", "bytes 0-\t9/44")][..],
        &[
            ("content-range", "bytes 0-9/44"),
            ("Content-Range", "bytes 0-8/44"),
        ],
        &[
            ("content-range", "bytes 0-9/44"),
            ("content-range", "bytes 0-9/44"),
        ],
        &[("content-range", "bytes 0-9/44, bytes 0-8/44")],
    ] {
        let server = mock(vec![
            ok(headers, &body),
            ok(&[("content-range", "bytes 0-9/44")], &body),
        ])
        .await;
        let error = server
            .client
            .upload_part_copy("bucket-ok", "dst", "upload", 1, "src", "object")
            .source_range(0, Some(9))
            .send()
            .await
            .expect_err(&format!("accepted Content-Range {headers:?}"));
        let unknown = error.unknown().expect("decode error");
        assert_eq!(unknown.operation, oss_native_sdk::Operation::UploadPartCopy);
        assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
        assert_eq!(unknown.http_status, Some(200));
        assert!(error.is_ambiguous_mutation());
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn upload_part_copy_whole_object_copy_does_not_require_content_range() {
    let server = mock(vec![ok(
        &[("x-oss-request-id", "part-copy-whole")],
        &copy_part_result("\"WHOLEETAG\""),
    )])
    .await;
    let copied = server
        .client
        .upload_part_copy("bucket-ok", "dst", "upload", 1, "src", "object")
        .send()
        .await
        .unwrap();
    assert_eq!(copied.etag.unwrap().as_str(), "\"WHOLEETAG\"");
    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].header("x-oss-copy-source-range").is_none());
}

#[tokio::test]
async fn upload_part_copy_requires_one_childless_valid_part_etag() {
    for body in [
        r#"<CopyPartResult><LastModified>2019-04-09T07:01:56.000Z</LastModified></CopyPartResult>"#,
        r#"<CopyPartResult><ETag> </ETag></CopyPartResult>"#,
        r#"<CopyPartResult><ETag><Nested>bad</Nested></ETag></CopyPartResult>"#,
        r#"<CopyPartResult><ETag>"PART<Nested/>ETAG"</ETag></CopyPartResult>"#,
        r#"<CopyPartResult><ETag>"FIRST"</ETag><ETag>"SECOND"</ETag></CopyPartResult>"#,
        r#"<CopyPartResult><ETag>"FIRST"</ETag><ETag/></CopyPartResult>"#,
    ] {
        let server = mock(vec![
            ok(&[("etag", "\"HEADER-ETAG-MUST-NOT-BE-USED\"")], body),
            ok(&[], &copy_part_result("\"PARTETAG\"")),
        ])
        .await;
        let error = server
            .client
            .upload_part_copy("bucket-ok", "dst", "upload", 1, "src", "object")
            .send()
            .await
            .expect_err(body);
        let unknown = error.unknown().expect("decode error");
        assert_eq!(unknown.operation, oss_native_sdk::Operation::UploadPartCopy);
        assert_eq!(unknown.phase, oss_native_sdk::UnknownPhase::Decode);
        assert_eq!(unknown.http_status, Some(200));
        assert!(error.is_ambiguous_mutation());
        assert!(unknown.detail.contains("ETag"), "body {body:?}");
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn upload_part_copy_http_200_error_document_is_service_error_not_success() {
    let body = r#"<Error><Code>InvalidArgument</Code><Message>bad copy source range</Message><RequestId>part-copy-error</RequestId></Error>"#;
    let server = mock(vec![ok(&[("content-range", "bytes 0-9/44")], body)]).await;

    let error = server
        .client
        .upload_part_copy("bucket-ok", "dst", "upload", 1, "src", "object")
        .source_range(0, Some(9))
        .send()
        .await
        .unwrap_err();
    let service = error.service().expect("service error");
    assert_eq!(service.http_status, 200);
    assert!(service.is_code("InvalidArgument"));
    assert_eq!(service.request_id.as_deref(), Some("part-copy-error"));
    assert!(service.may_have_applied);
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn upload_part_copy_rejects_bad_range_and_version_before_sending() {
    let server = mock(vec![]).await;
    for result in [
        server
            .client
            .upload_part_copy("bucket-ok", "dst", "upload", 1, "src", "object")
            .source_range(9, Some(8))
            .send()
            .await,
        server
            .client
            .upload_part_copy("bucket-ok", "dst", "upload", 1, "src", "object")
            .source_version_id("bad\nversion")
            .send()
            .await,
    ] {
        assert!(matches!(result, Err(Error::InvalidInput(_))));
    }
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn clean_restored_object_posts_signed_subresource_and_never_retries() {
    let server = mock(vec![
        response("200 OK", &[("x-oss-request-id", "clean-1")], ""),
        response(
            "409 Conflict",
            &[
                ("x-oss-request-id", "clean-2"),
                ("content-type", "application/xml"),
            ],
            r#"<Error><Code>ArchiveRestoreNotFinished</Code><Message>not finished</Message><RequestId>clean-2</RequestId></Error>"#,
        ),
    ])
    .await;

    let cleaned = server
        .client
        .clean_restored_object("bucket-ok", "cold/object.bin")
        .await
        .unwrap();
    assert_eq!(cleaned.bucket, "bucket-ok");
    assert_eq!(cleaned.key, "cold/object.bin");
    assert_eq!(cleaned.diagnostics.request_id.as_deref(), Some("clean-1"));

    let error = server
        .client
        .clean_restored_object("bucket-ok", "cold/object.bin")
        .await
        .unwrap_err();
    let service = error.service().unwrap();
    assert_eq!(service.http_status, 409);
    assert!(service.is_code("ArchiveRestoreNotFinished"));
    assert!(!error.is_ambiguous_mutation());

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method(), "POST");
    assert_eq!(
        requests[0].path(),
        "/bucket-ok/cold/object.bin?cleanRestoredObject"
    );
    assert_eq!(requests[0].header("content-length"), Some("0"));
    assert!(requests[0].body.is_empty());
    let signed = sign_with(
        &requests[0],
        "POST",
        "/bucket-ok/cold/object.bin",
        &["content-length"],
    );
    assert_eq!(signed.authorization, requests[0].authorization());
}

#[tokio::test]
async fn versioned_get_head_and_acl_send_version_id_and_expose_it() {
    let acl_body = r#"<?xml version="1.0" encoding="UTF-8"?>
<AccessControlPolicy>
  <Owner>
    <ID>owner-1</ID>
    <DisplayName>owner name</DisplayName>
  </Owner>
  <AccessControlList>
    <Grant>public-read</Grant>
  </AccessControlList>
</AccessControlPolicy>"#;
    let server = mock(vec![
        response(
            "200 OK",
            &[("content-length", "3"), ("x-oss-version-id", "v+1/==")],
            "abc",
        ),
        response("200 OK", &[("x-oss-version-id", "v+1/==")], ""),
        ok(
            &[
                ("content-type", "application/xml"),
                ("x-oss-version-id", "v+1/=="),
            ],
            acl_body,
        ),
    ])
    .await;

    let mut downloaded = server
        .client
        .get_object("bucket-ok", "dir/object.bin")
        .version_id("v+1/==")
        .send()
        .await
        .unwrap();
    assert_eq!(downloaded.version_id.as_deref(), Some("v+1/=="));
    while let Some(chunk) = downloaded.body.next().await {
        chunk.unwrap();
    }

    let head = server
        .client
        .head_object("bucket-ok", "dir/object.bin")
        .version_id("v+1/==")
        .send()
        .await
        .unwrap();
    assert_eq!(head.version_id.as_deref(), Some("v+1/=="));

    let acl = server
        .client
        .get_object_acl("bucket-ok", "dir/object.bin")
        .version_id("v+1/==")
        .send()
        .await
        .unwrap();
    // The response shape stays source-compatible: no response version_id.
    assert_eq!(acl.acl, ObjectAcl::PublicRead);

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[0].path(),
        "/bucket-ok/dir/object.bin?versionId=v%2B1%2F%3D%3D"
    );
    assert_eq!(
        requests[1].path(),
        "/bucket-ok/dir/object.bin?versionId=v%2B1%2F%3D%3D"
    );
    assert_eq!(
        requests[2].path(),
        "/bucket-ok/dir/object.bin?acl&versionId=v%2B1%2F%3D%3D"
    );
}

#[tokio::test]
async fn versioned_reads_reject_empty_or_control_version_ids_without_dispatch() {
    let server = mock(vec![]).await;
    for invalid in ["", "bad\nversion"] {
        assert!(matches!(
            server
                .client
                .get_object("bucket-ok", "object")
                .version_id(invalid)
                .send()
                .await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            server
                .client
                .head_object("bucket-ok", "object")
                .version_id(invalid)
                .send()
                .await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            server
                .client
                .get_object_acl("bucket-ok", "object")
                .version_id(invalid)
                .send()
                .await,
            Err(Error::InvalidInput(_))
        ));
    }
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn put_object_acl_sends_required_header_and_rejects_unknown_before_dispatch() {
    let server = mock(vec![response(
        "200 OK",
        &[
            ("x-oss-version-id", "v-acl"),
            ("x-oss-request-id", "put-acl-1"),
        ],
        "",
    )])
    .await;

    let result = server
        .client
        .put_object_acl("bucket-ok", "dir/object.bin", ObjectAcl::PublicReadWrite)
        .send()
        .await
        .unwrap();
    assert_eq!(result.version_id.as_deref(), Some("v-acl"));

    assert!(matches!(
        server
            .client
            .put_object_acl("bucket-ok", "object", ObjectAcl::Unknown)
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method(), "PUT");
    assert_eq!(requests[0].path(), "/bucket-ok/dir/object.bin?acl");
    assert_eq!(
        requests[0].header("x-oss-object-acl"),
        Some("public-read-write")
    );
    assert_eq!(requests[0].header("content-length"), Some("0"));
    let signed = sign_with(
        &requests[0],
        "PUT",
        "/bucket-ok/dir/object.bin",
        &["content-length"],
    );
    assert_eq!(signed.authorization, requests[0].authorization());
}

#[tokio::test]
async fn get_object_tagging_parses_order_and_version_and_fails_closed() {
    let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<Tagging>
  <TagSet>
    <Tag><Key>a</Key><Value>1</Value></Tag>
    <Tag><Key>b</Key><Value>two words</Value></Tag>
    <Tag><Key>empty</Key><Value></Value></Tag>
  </TagSet>
</Tagging>"#;
    let server = mock(vec![
        ok(
            &[
                ("content-type", "application/xml"),
                ("x-oss-version-id", "v-tags"),
            ],
            body,
        ),
        ok(
            &[("content-type", "application/xml")],
            r#"<Tagging><TagSet><Tag><Value>1</Value></Tag></TagSet></Tagging>"#,
        ),
    ])
    .await;

    let tags = server
        .client
        .get_object_tagging("bucket-ok", "dir/object.bin")
        .send()
        .await
        .unwrap();
    assert_eq!(tags.version_id.as_deref(), Some("v-tags"));
    assert_eq!(
        tags.tags,
        vec![
            ObjectTag::new("a", "1"),
            ObjectTag::new("b", "two words"),
            ObjectTag::new("empty", ""),
        ]
    );

    assert!(matches!(
        server
            .client
            .get_object_tagging("bucket-ok", "dir/object.bin")
            .send()
            .await,
        Err(Error::OutcomeUnknown(_))
    ));

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests[0].method(), "GET");
    assert_eq!(requests[0].path(), "/bucket-ok/dir/object.bin?tagging");
    let signed = sign_with(&requests[0], "GET", "/bucket-ok/dir/object.bin", &[]);
    assert_eq!(signed.authorization, requests[0].authorization());
}

#[tokio::test]
async fn put_object_tagging_sends_exact_body_and_validates_before_dispatch() {
    let server = mock(vec![response(
        "200 OK",
        &[
            ("x-oss-version-id", "v-put-tags"),
            ("x-oss-request-id", "put-tags-1"),
        ],
        "",
    )])
    .await;

    let tags = vec![
        ObjectTag::new("a key", "value +-=._:/"),
        ObjectTag::new("empty", ""),
    ];
    let result = server
        .client
        .put_object_tagging("bucket-ok", "dir/object.bin", tags.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(result.version_id.as_deref(), Some("v-put-tags"));

    let too_many = (0..11)
        .map(|index| ObjectTag::new(format!("k{index}"), ""))
        .collect();
    assert!(matches!(
        server
            .client
            .put_object_tagging("bucket-ok", "object", too_many)
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        server
            .client
            .put_object_tagging(
                "bucket-ok",
                "object",
                vec![ObjectTag::new("dup", "1"), ObjectTag::new("dup", "2")],
            )
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method(), "PUT");
    assert_eq!(requests[0].path(), "/bucket-ok/dir/object.bin?tagging");
    assert_eq!(requests[0].header("content-type"), Some("application/xml"));
    assert_eq!(
        String::from_utf8(requests[0].body.clone()).unwrap(),
        "<Tagging><TagSet><Tag><Key>a key</Key><Value>value +-=._:/</Value></Tag><Tag><Key>empty</Key><Value></Value></Tag></TagSet></Tagging>"
    );
    let signed = sign_with(
        &requests[0],
        "PUT",
        "/bucket-ok/dir/object.bin",
        &["content-length"],
    );
    assert_eq!(signed.authorization, requests[0].authorization());
}

#[tokio::test]
async fn put_object_tagging_rejects_forbidden_alphabet_and_lengths() {
    let server = mock(vec![]).await;
    for tags in [
        vec![ObjectTag::new("a&b", "ok")],
        vec![ObjectTag::new("ok", "<v>")],
        vec![ObjectTag::new("ok", ">v")],
        vec![ObjectTag::new("对象", "tag")],
        vec![ObjectTag::new("bad\u{1}", "tag")],
        vec![ObjectTag::new("a", "\u{7f}")],
        vec![ObjectTag::new("k".repeat(129), "ok")],
        vec![ObjectTag::new("ok", "v".repeat(257))],
    ] {
        assert!(matches!(
            server
                .client
                .put_object_tagging("bucket-ok", "object", tags.clone())
                .send()
                .await,
            Err(Error::InvalidInput(_))
        ));
    }
    let too_many = (0..11)
        .map(|index| ObjectTag::new(format!("k{index}"), "ok"))
        .collect();
    assert!(matches!(
        server
            .client
            .put_object_tagging("bucket-ok", "object", too_many)
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn put_object_tagging_preserves_spaces_and_boundary_lengths() {
    let server = mock(vec![response(
        "200 OK",
        &[
            ("x-oss-version-id", "v-put-tags-2"),
            ("x-oss-request-id", "put-tags-2"),
        ],
        "",
    )])
    .await;
    let boundary = vec![
        ObjectTag::new("k".repeat(128), "v".repeat(256)),
        ObjectTag::new("k  ey", "  spaced  value  "),
    ];
    let result = server
        .client
        .put_object_tagging("bucket-ok", "dir/object.bin", boundary.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(result.version_id.as_deref(), Some("v-put-tags-2"));
    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let boundary_body = format!(
        "<Tagging><TagSet><Tag><Key>{}</Key><Value>{}</Value></Tag><Tag><Key>k  ey</Key><Value>  spaced  value  </Value></Tag></TagSet></Tagging>",
        "k".repeat(128),
        "v".repeat(256)
    );
    assert_eq!(
        String::from_utf8(requests[0].body.clone()).unwrap(),
        boundary_body
    );
    let signed = sign_with(
        &requests[0],
        "PUT",
        "/bucket-ok/dir/object.bin",
        &["content-length"],
    );
    assert_eq!(signed.authorization, requests[0].authorization());
}

#[tokio::test]
async fn delete_object_tagging_sends_no_body_and_parses_version() {
    let server = mock(vec![response(
        "204 No Content",
        &[
            ("x-oss-version-id", "v-del-tags"),
            ("x-oss-request-id", "del-tags-1"),
        ],
        "",
    )])
    .await;

    let result = server
        .client
        .delete_object_tagging("bucket-ok", "dir/object.bin")
        .send()
        .await
        .unwrap();
    assert_eq!(result.version_id.as_deref(), Some("v-del-tags"));
    assert_eq!(result.diagnostics.request_id.as_deref(), Some("del-tags-1"));

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests[0].method(), "DELETE");
    assert_eq!(requests[0].path(), "/bucket-ok/dir/object.bin?tagging");
    assert!(requests[0].body.is_empty());
    assert!(requests[0].header("content-type").is_none());
    let signed = sign_with(&requests[0], "DELETE", "/bucket-ok/dir/object.bin", &[]);
    assert_eq!(signed.authorization, requests[0].authorization());
}

#[tokio::test]
async fn get_symlink_requires_target_and_parses_headers() {
    let server = mock(vec![
        ok(
            &[
                ("x-oss-symlink-target", "dir%2Ftarget%20a.jpg"),
                ("etag", "\"LINKETAG\""),
                ("last-modified", "Tue, 09 Apr 2019 06:50:48 GMT"),
                ("x-oss-version-id", "v-link"),
                ("x-oss-meta-name", "demo"),
                ("x-oss-request-id", "get-link-1"),
            ],
            "",
        ),
        ok(&[("x-oss-request-id", "get-link-2")], ""),
    ])
    .await;

    let link = server
        .client
        .get_symlink("bucket-ok", "dir/link.jpg")
        .send()
        .await
        .unwrap();
    assert_eq!(link.target, "dir/target a.jpg");
    assert_eq!(link.etag.unwrap().as_str(), "\"LINKETAG\"");
    assert_eq!(
        link.last_modified.as_deref(),
        Some("Tue, 09 Apr 2019 06:50:48 GMT")
    );
    assert_eq!(link.version_id.as_deref(), Some("v-link"));
    assert_eq!(link.metadata.get("name").map(String::as_str), Some("demo"));

    assert!(matches!(
        server
            .client
            .get_symlink("bucket-ok", "dir/link.jpg")
            .send()
            .await,
        Err(Error::OutcomeUnknown(_))
    ));

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests[0].method(), "GET");
    assert_eq!(requests[0].path(), "/bucket-ok/dir/link.jpg?symlink");
    let signed = sign_with(&requests[0], "GET", "/bucket-ok/dir/link.jpg", &[]);
    assert_eq!(signed.authorization, requests[0].authorization());
}

#[tokio::test]
async fn put_symlink_sends_signed_headers_and_rejects_invalid_input_locally() {
    let server = mock(vec![response(
        "200 OK",
        &[
            ("etag", "\"LINKETAG\""),
            ("x-oss-version-id", "v-put-link"),
            ("x-oss-request-id", "put-link-1"),
        ],
        "",
    )])
    .await;

    let result = server
        .client
        .put_symlink("bucket-ok", "dir/link.jpg", "dir/target a.jpg")
        .object_acl(ObjectAcl::PublicRead)
        .storage_class(StorageClass::ColdArchive)
        .metadata(BTreeMap::from([("name".into(), "demo".into())]))
        .send()
        .await
        .unwrap();
    assert_eq!(result.etag.unwrap().as_str(), "\"LINKETAG\"");
    assert_eq!(result.version_id.as_deref(), Some("v-put-link"));

    assert!(matches!(
        server
            .client
            .put_symlink("bucket-ok", "link", "target")
            .object_acl(ObjectAcl::Unknown)
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        server
            .client
            .put_symlink("bucket-ok", "link", "")
            .send()
            .await,
        Err(Error::InvalidInput(_))
    ));

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method(), "PUT");
    assert_eq!(requests[0].path(), "/bucket-ok/dir/link.jpg?symlink");
    assert_eq!(
        requests[0].header("x-oss-symlink-target"),
        Some("dir%2Ftarget%20a.jpg")
    );
    assert_eq!(requests[0].header("x-oss-forbid-overwrite"), Some("true"));
    assert_eq!(requests[0].header("x-oss-object-acl"), Some("public-read"));
    assert_eq!(
        requests[0].header("x-oss-storage-class"),
        Some("ColdArchive")
    );
    assert_eq!(requests[0].header("x-oss-meta-name"), Some("demo"));
    assert_eq!(requests[0].header("content-length"), Some("0"));
    let signed = sign_with(
        &requests[0],
        "PUT",
        "/bucket-ok/dir/link.jpg",
        &["content-length"],
    );
    assert_eq!(signed.authorization, requests[0].authorization());
}
