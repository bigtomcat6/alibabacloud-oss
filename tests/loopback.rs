//! Integration tests against a loopback HTTP server.
//!
//! These tests assert what actually crosses the socket: request line, headers,
//! signature, and bytes. They use synthetic credentials and never touch a real
//! OSS endpoint.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use oss_native_sdk::{Client, CompletedPart, Credentials, Error, StorageClass, VersioningStatus};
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
  <UploadId>upload-id-1</UploadId>
  <EncodingType>url</EncodingType>
</InitiateMultipartUploadResult>"#;
    let list = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListPartsResult>
  <Bucket>test-bucket</Bucket>
  <Key>multi%2Fpart.bin</Key>
  <UploadId>upload-id-1</UploadId>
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
        .list_parts("test-bucket", "multi/part.bin", "upload-id-1")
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
  <UploadId>u-1</UploadId>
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
