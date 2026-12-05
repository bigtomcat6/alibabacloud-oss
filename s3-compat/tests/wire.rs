use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aws_sdk_s3::error::DisplayErrorContext;
use aws_sdk_s3::presigning::PresigningConfig;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart, Delete, ObjectIdentifier};
use aws_sdk_s3::Client;
use aws_smithy_http_client::test_util::{capture_request, infallible_client_fn};
use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
use bytes::Bytes;
use oss_s3_compat::{alibaba, AddressingStyle, ConfigError, Credentials, Options};

fn creds() -> Credentials {
    Credentials::new(
        "TESTACCESSKEYID",
        "test-secret-access-key",
        None,
        None,
        "oss-s3-compat-test",
    )
}

fn http_config(
    builder: aws_sdk_s3::config::Builder,
    http_client: aws_smithy_http_client::test_util::CaptureRequestHandler,
) -> aws_sdk_s3::Config {
    builder.http_client(http_client).build()
}

fn header<'a>(
    request: &'a aws_smithy_runtime_api::client::orchestrator::HttpRequest,
    name: &str,
) -> Option<&'a str> {
    request.headers().get(name)
}

fn credential_scope(authorization: &str) -> &str {
    let rest = authorization
        .strip_prefix("AWS4-HMAC-SHA256 Credential=")
        .expect("SigV4 authorization");
    rest.split(',').next().expect("credential scope")
}

fn assert_no_optional_checksum_headers(
    request: &aws_smithy_runtime_api::client::orchestrator::HttpRequest,
) {
    for (name, _) in request.headers() {
        assert!(
            !name.starts_with("x-amz-checksum-"),
            "unexpected checksum header {name}"
        );
    }
    assert_eq!(header(request, "x-amz-sdk-checksum-algorithm"), None);
    assert_eq!(header(request, "x-amz-trailer"), None);
    assert_eq!(header(request, "x-amz-decoded-content-length"), None);
}

#[tokio::test]
async fn alibaba_public_preset_signs_buffered_put_payload() {
    let (http_client, request) = capture_request(None);
    let options = alibaba::Options::new("cn-hangzhou", creds());
    let config = http_config(alibaba::config(&options).unwrap(), http_client);
    let client = Client::from_conf(config);

    client
        .put_object()
        .bucket("examplebucket")
        .key("dir/object.bin")
        .body(ByteStream::from_static(b"hello"))
        .send()
        .await
        .expect("captured 200");

    let request = request.expect_request();
    assert_eq!(request.method(), "PUT");
    let uri = request.uri();
    assert!(uri.starts_with("https://examplebucket."));
    assert!(uri.contains(".oss-cn-hangzhou.aliyuncs.com/dir/object.bin"));
    assert_eq!(header(&request, "content-length"), Some("5"));
    assert_eq!(
        header(&request, "x-amz-content-sha256"),
        Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    );
    assert_eq!(header(&request, "x-oss-content-sha256"), None);
    assert_eq!(header(&request, "transfer-encoding"), None);
    assert!(header(&request, "content-encoding")
        .map(|value| !value.contains("aws-chunked"))
        .unwrap_or(true));
    assert_no_optional_checksum_headers(&request);
    assert_eq!(request.body().bytes(), Some(b"hello".as_slice()));

    let authorization = header(&request, "authorization").expect("signed request");
    let scope = credential_scope(authorization);
    let parts: Vec<_> = scope.split('/').collect();
    assert_eq!(parts.len(), 5, "scope: {scope}");
    assert_eq!(parts[0], "TESTACCESSKEYID");
    assert_eq!(parts[1].len(), 8);
    assert!(parts[1].chars().all(|c| c.is_ascii_digit()));
    assert_eq!(parts[2], "cn-hangzhou");
    assert_eq!(parts[3], "s3");
    assert_eq!(parts[4], "aws4_request");
    let amz_date = header(&request, "x-amz-date").expect("x-amz-date");
    assert!(amz_date.starts_with(parts[1]), "{amz_date} vs {scope}");
    assert!(
        authorization.contains("x-amz-content-sha256"),
        "the signed payload hash must be in SignedHeaders: {authorization}"
    );
    assert!(
        !authorization.contains("x-oss-content-sha256"),
        "the AWS-standard surface uses x-amz-content-sha256: {authorization}"
    );
}

#[tokio::test]
async fn alibaba_internal_preset_uses_internal_endpoint() {
    let (http_client, request) = capture_request(None);
    let options = alibaba::Options::internal("cn-hangzhou", creds());
    let config = http_config(alibaba::config(&options).unwrap(), http_client);
    let client = Client::from_conf(config);

    client
        .head_object()
        .bucket("examplebucket")
        .key("key")
        .send()
        .await
        .expect("captured 200");

    assert_eq!(
        request.expect_request().uri(),
        "https://examplebucket.s3.oss-cn-hangzhou-internal.aliyuncs.com/key"
    );
}

#[tokio::test]
async fn generic_path_style_keeps_signed_known_length_payload() {
    let (http_client, request) = capture_request(None);
    let options = Options::new(
        "https://s3.example.test:8443",
        "us-east-1",
        creds(),
        AddressingStyle::Path,
    );
    let config = http_config(oss_s3_compat::config(&options).unwrap(), http_client);
    let client = Client::from_conf(config);

    client
        .put_object()
        .bucket("examplebucket")
        .key("k")
        .body(ByteStream::from_static(b"hello"))
        .send()
        .await
        .expect("captured 200");

    let request = request.expect_request();
    assert_eq!(
        request.uri().split('?').next().unwrap(),
        "https://s3.example.test:8443/examplebucket/k"
    );
    assert_eq!(header(&request, "content-length"), Some("5"));
    assert_eq!(
        header(&request, "x-amz-content-sha256"),
        Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    );
    assert_eq!(header(&request, "x-oss-content-sha256"), None);
    assert_eq!(header(&request, "transfer-encoding"), None);
    assert_no_optional_checksum_headers(&request);
    assert_eq!(request.body().bytes(), Some(b"hello".as_slice()));

    let authorization = header(&request, "authorization").expect("signed request");
    let scope = credential_scope(authorization);
    assert!(scope.ends_with("/us-east-1/s3/aws4_request"), "{scope}");
}

#[tokio::test]
async fn generic_virtual_host_is_explicit_and_has_no_double_slash() {
    let (http_client, request) = capture_request(None);
    let options = Options::new(
        "https://s3.example.test/",
        "eu-west-1",
        creds(),
        AddressingStyle::VirtualHost,
    );
    let config = http_config(oss_s3_compat::config(&options).unwrap(), http_client);
    let client = Client::from_conf(config);

    client
        .head_object()
        .bucket("examplebucket")
        .key("a/b")
        .send()
        .await
        .expect("captured 200");

    assert_eq!(
        request.expect_request().uri(),
        "https://examplebucket.s3.example.test/a/b"
    );
}

#[tokio::test]
async fn alibaba_upload_part_signs_buffered_payload_without_aws_chunked() {
    let (http_client, request) = capture_request(None);
    let options = alibaba::Options::new("cn-hangzhou", creds());
    let config = http_config(alibaba::config(&options).unwrap(), http_client);
    let client = Client::from_conf(config);

    client
        .upload_part()
        .bucket("examplebucket")
        .key("large.bin")
        .upload_id("upload-id")
        .part_number(1)
        .body(ByteStream::from(Bytes::from_static(b"0123456789")))
        .send()
        .await
        .expect("captured 200");

    let request = request.expect_request();
    assert_eq!(request.method(), "PUT");
    assert!(request.uri().starts_with("https://examplebucket."));
    assert!(request
        .uri()
        .contains(".oss-cn-hangzhou.aliyuncs.com/large.bin?"));
    assert!(request.uri().contains("partNumber=1"));
    assert!(request.uri().contains("uploadId=upload-id"));
    assert_eq!(header(&request, "content-length"), Some("10"));
    assert_eq!(
        header(&request, "x-amz-content-sha256"),
        Some("84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882")
    );
    assert_eq!(header(&request, "x-oss-content-sha256"), None);
    assert_eq!(header(&request, "transfer-encoding"), None);
    assert!(header(&request, "content-encoding")
        .map(|value| !value.contains("aws-chunked"))
        .unwrap_or(true));
    assert_no_optional_checksum_headers(&request);
    assert_eq!(request.body().bytes(), Some(b"0123456789".as_slice()));

    let authorization = header(&request, "authorization").expect("signed request");
    assert!(
        authorization.contains("x-amz-content-sha256"),
        "the signed payload hash must be in SignedHeaders: {authorization}"
    );
}

#[tokio::test]
async fn alibaba_complete_multipart_upload_signs_xml_payload() {
    let (http_client, request) = capture_request(None);
    let options = alibaba::Options::new("cn-hangzhou", creds());
    let config = http_config(alibaba::config(&options).unwrap(), http_client);
    let client = Client::from_conf(config);

    let _ = client
        .complete_multipart_upload()
        .bucket("examplebucket")
        .key("large.bin")
        .upload_id("upload-id")
        .multipart_upload(
            CompletedMultipartUpload::builder()
                .parts(
                    CompletedPart::builder()
                        .part_number(1)
                        .e_tag("\"etag\"")
                        .build(),
                )
                .build(),
        )
        .send()
        .await;

    let request = request.expect_request();
    assert_eq!(request.method(), "POST");
    assert!(request.uri().starts_with("https://examplebucket."));
    assert!(request
        .uri()
        .contains(".oss-cn-hangzhou.aliyuncs.com/large.bin?"));
    assert!(request.uri().contains("uploadId=upload-id"));
    assert_eq!(header(&request, "content-type"), Some("application/xml"));

    let body = request.body().bytes().expect("buffered XML body");
    let expected_body = concat!(
        "<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
        "<Part><ETag>&quot;etag&quot;</ETag><PartNumber>1</PartNumber></Part>",
        "</CompleteMultipartUpload>"
    )
    .as_bytes();
    assert_eq!(body, expected_body);
    assert_eq!(
        header(&request, "content-length"),
        Some(expected_body.len().to_string().as_str())
    );
    assert_eq!(
        header(&request, "x-amz-content-sha256"),
        Some("cb2fae4f42811c91776786c33d20edb9018dcbc67da47eac4d3171f73a8c1228")
    );
    assert_eq!(header(&request, "x-oss-content-sha256"), None);
    assert_eq!(header(&request, "transfer-encoding"), None);
    assert!(header(&request, "content-encoding")
        .map(|value| !value.contains("aws-chunked"))
        .unwrap_or(true));
    assert_no_optional_checksum_headers(&request);

    let authorization = header(&request, "authorization").expect("signed request");
    assert!(
        authorization.contains("x-amz-content-sha256"),
        "the signed payload hash must be in SignedHeaders: {authorization}"
    );
}

#[tokio::test]
async fn alibaba_delete_objects_keeps_required_crc32_and_signs_the_body() {
    let (http_client, request) = capture_request(None);
    let options = alibaba::Options::new("cn-hangzhou", creds());
    let config = http_config(alibaba::config(&options).unwrap(), http_client);
    let client = Client::from_conf(config);

    let _ = client
        .delete_objects()
        .bucket("examplebucket")
        .delete(
            Delete::builder()
                .objects(
                    ObjectIdentifier::builder()
                        .key("k")
                        .build()
                        .expect("object identifier"),
                )
                .build()
                .expect("delete"),
        )
        .send()
        .await;

    let request = request.expect_request();
    assert_eq!(request.method(), "POST");
    assert!(request.uri().contains("delete"));
    assert_eq!(header(&request, "content-md5"), None);
    assert_eq!(
        header(&request, "x-amz-sdk-checksum-algorithm"),
        Some("CRC32")
    );
    assert!(
        header(&request, "x-amz-checksum-crc32").is_some(),
        "the SDK's required checksum must remain visible"
    );

    let body = request.body().bytes().expect("buffered XML body");
    let expected_body = concat!(
        "<Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
        "<Object><Key>k</Key></Object></Delete>"
    )
    .as_bytes();
    assert_eq!(body, expected_body);
    assert_eq!(
        header(&request, "x-amz-content-sha256"),
        Some("ee14008cf8b8dc1560aef85ac8e299c5afd06c7dc857e44ce281beffe62f093d")
    );
}

#[tokio::test]
async fn alibaba_presigned_put_uses_virtual_host_and_upstream_unsigned_signature() {
    let client = alibaba::client(&alibaba::Options::new("cn-hangzhou", creds())).unwrap();
    let presigning = PresigningConfig::expires_in(Duration::from_secs(60)).unwrap();

    let request = client
        .put_object()
        .bucket("examplebucket")
        .key("dir/object.bin")
        .presigned(presigning)
        .await
        .expect("presigned URL");

    let uri = request.uri();
    assert!(uri.starts_with("https://examplebucket."));
    assert!(uri.contains(".oss-cn-hangzhou.aliyuncs.com/dir/object.bin"));
    assert!(request.uri().contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
    assert!(request.uri().contains("X-Amz-Signature="));
    assert!(
        !request.uri().contains("UNSIGNED-PAYLOAD"),
        "the upstream presigner does not expose a content hash in the URL"
    );
}

#[tokio::test]
async fn alibaba_rejects_fallback_path_addressing_for_invalid_bucket_names() {
    let (http_client, request) = capture_request(None);
    let options = alibaba::Options::new("cn-hangzhou", creds());
    let config = http_config(alibaba::config(&options).unwrap(), http_client);
    let client = Client::from_conf(config);

    let error = client
        .put_object()
        .bucket("my.dotted.bucket")
        .key("key")
        .body(ByteStream::from_static(b"hello"))
        .send()
        .await
        .expect_err("dotted bucket names cannot use OSS virtual hosting");
    let rendered = format!("{error} {error:?}");
    assert!(
        rendered.contains("alibaba-virtual-host-guard"),
        "unexpected error: {rendered}"
    );
    assert!(!rendered.contains("my.dotted.bucket"));
    request.expect_no_request();
}

#[tokio::test]
async fn alibaba_presigning_rejects_fallback_path_addressing() {
    let client = alibaba::client(&alibaba::Options::new("cn-hangzhou", creds())).unwrap();
    let presigning = PresigningConfig::expires_in(Duration::from_secs(60)).unwrap();

    let error = client
        .put_object()
        .bucket("my.dotted.bucket")
        .key("key")
        .presigned(presigning)
        .await
        .expect_err("presigning must not silently fall back to path style");
    let rendered = format!("{error} {error:?}");
    assert!(
        rendered.contains("alibaba-virtual-host-guard"),
        "unexpected error: {rendered}"
    );
    assert!(!rendered.contains("my.dotted.bucket"));
}

#[tokio::test]
async fn alibaba_rejects_unsupported_buckets_before_identity_resolution() {
    let calls = Arc::new(AtomicUsize::new(0));
    let http_client = infallible_client_fn({
        let calls = Arc::clone(&calls);
        move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            // Reject both hidden CreateSession calls and the caller's request.
            HttpResponse::new(
                403.try_into().unwrap(),
                "<Error><Code>AccessDenied</Code></Error>".into(),
            )
            .try_into_http1x()
            .unwrap()
        }
    });
    let options = alibaba::Options::new("cn-hangzhou", creds());
    let client = Client::from_conf(
        alibaba::config(&options)
            .unwrap()
            .http_client(http_client)
            .build(),
    );

    for bucket in [
        "example--usw2-az1--x-s3",
        "example--usw2-az1--xa-s3",
        "my.dotted.bucket",
        "arn:aws:s3:us-west-2:123456789012:accesspoint/example",
    ] {
        let sent = client.put_object().bucket(bucket).key("key").send().await;
        let send_calls = calls.swap(0, Ordering::SeqCst);
        let presigned = client
            .put_object()
            .bucket(bucket)
            .key("key")
            .presigned(PresigningConfig::expires_in(Duration::from_secs(60)).unwrap())
            .await;
        let presign_calls = calls.swap(0, Ordering::SeqCst);
        assert_eq!(
            [send_calls, presign_calls],
            [0, 0],
            "HTTP calls [send, presign] for {bucket}"
        );

        for error in [
            sent.expect_err("must not send an unsupported bucket name"),
            presigned.expect_err("must not presign an unsupported bucket name"),
        ] {
            let rendered = format!("{} {error:?}", DisplayErrorContext(&error));
            assert!(rendered.contains("read_Before_attempt"), "{rendered}");
            assert!(rendered.contains("the Alibaba OSS preset requires a valid OSS bucket name"));
            for sensitive in [bucket, "TESTACCESSKEYID", "test-secret-access-key"] {
                assert!(!rendered.contains(sensitive));
            }
        }
    }
}

#[tokio::test]
async fn generic_virtual_host_falls_back_to_path_for_ip_and_dotted_names() {
    let (http_client, request) = capture_request(None);
    let options = Options::new(
        "https://192.0.2.1:9000",
        "us-east-1",
        creds(),
        AddressingStyle::VirtualHost,
    );
    let config = http_config(oss_s3_compat::config(&options).unwrap(), http_client);
    let client = Client::from_conf(config);
    client
        .head_object()
        .bucket("examplebucket")
        .key("k")
        .send()
        .await
        .expect("captured 200");
    assert_eq!(
        request.expect_request().uri(),
        "https://192.0.2.1:9000/examplebucket/k"
    );

    let (http_client, request) = capture_request(None);
    let options = Options::new(
        "https://s3.example.test",
        "us-east-1",
        creds(),
        AddressingStyle::VirtualHost,
    );
    let config = http_config(oss_s3_compat::config(&options).unwrap(), http_client);
    let client = Client::from_conf(config);
    client
        .head_object()
        .bucket("my.dotted.bucket")
        .key("k")
        .send()
        .await
        .expect("captured 200");
    assert_eq!(
        request.expect_request().uri(),
        "https://s3.example.test/my.dotted.bucket/k"
    );
}

#[test]
fn endpoint_validation_rejects_credentials_without_leaking_them() {
    let options = Options::new(
        "https://AKIDLEAKME:secretLEAKME@example.test",
        "us-east-1",
        creds(),
        AddressingStyle::Path,
    );
    let error = oss_s3_compat::config(&options).unwrap_err();
    assert_eq!(error, ConfigError::EndpointUserInfo);
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains("AKIDLEAKME"));
    assert!(!rendered.contains("secretLEAKME"));
}

#[test]
fn endpoint_validation_is_explicit_and_https_by_default() {
    let insecure = Options::new(
        "http://127.0.0.1:9000",
        "us-east-1",
        creds(),
        AddressingStyle::Path,
    );
    assert_eq!(
        oss_s3_compat::config(&insecure).unwrap_err(),
        ConfigError::InsecureEndpoint
    );

    let mut allowed = insecure;
    allowed.allow_insecure_http = true;
    assert!(oss_s3_compat::config(&allowed).is_ok());

    for endpoint in [
        "",
        "example.test",
        "ftp://example.test",
        "https://example.test/a/prefix",
        "https://example.test/?x=1",
        "https://example.test/#fragment",
    ] {
        let options = Options::new(endpoint, "us-east-1", creds(), AddressingStyle::Path);
        assert!(
            matches!(
                oss_s3_compat::config(&options),
                Err(ConfigError::EmptyEndpoint
                    | ConfigError::InvalidEndpoint
                    | ConfigError::EndpointPath
                    | ConfigError::EndpointQueryOrFragment)
            ),
            "endpoint {endpoint:?} should be rejected"
        );
    }
}

#[test]
fn invalid_credentials_and_regions_are_rejected_locally() {
    let empty_id = Credentials::new("", "secret", None, None, "test");
    let options = Options::new(
        "https://example.test",
        "us-east-1",
        empty_id,
        AddressingStyle::Path,
    );
    assert_eq!(
        oss_s3_compat::config(&options).unwrap_err(),
        ConfigError::EmptyAccessKeyId
    );

    let whitespace = Credentials::new("AKID ", "secret", None, None, "test");
    let options = Options::new(
        "https://example.test",
        "us-east-1",
        whitespace,
        AddressingStyle::Path,
    );
    assert_eq!(
        oss_s3_compat::config(&options).unwrap_err(),
        ConfigError::InvalidCredentialWhitespace
    );

    let options = Options::new(
        "https://example.test",
        "bad region",
        creds(),
        AddressingStyle::Path,
    );
    assert_eq!(
        oss_s3_compat::config(&options).unwrap_err(),
        ConfigError::InvalidRegion
    );

    let alibaba_options = alibaba::Options::new("oss-cn-hangzhou", creds());
    assert_eq!(
        alibaba::config(&alibaba_options).unwrap_err(),
        ConfigError::InvalidRegion
    );
}

#[test]
fn options_debug_redacts_credentials_and_endpoint() {
    let options = Options::new(
        "https://example.test",
        "us-east-1",
        creds(),
        AddressingStyle::Path,
    );
    let rendered = format!("{options:?}");
    assert!(!rendered.contains("TESTACCESSKEYID"));
    assert!(!rendered.contains("test-secret-access-key"));
    assert!(!rendered.contains("example.test"));

    let alibaba_options = alibaba::Options::new("cn-hangzhou", creds());
    let rendered = format!("{alibaba_options:?}");
    assert!(!rendered.contains("TESTACCESSKEYID"));
    assert!(!rendered.contains("test-secret-access-key"));
    assert!(rendered.contains("cn-hangzhou"));
}

#[test]
fn retries_are_disabled() {
    let options = alibaba::Options::new("cn-hangzhou", creds());
    let config = alibaba::config(&options).unwrap().build();
    assert_eq!(config.retry_config().unwrap().max_attempts(), 1);
    assert_eq!(
        config.request_checksum_calculation(),
        Some(&aws_sdk_s3::config::RequestChecksumCalculation::WhenRequired)
    );
    assert_eq!(
        config.response_checksum_validation(),
        Some(&aws_sdk_s3::config::ResponseChecksumValidation::WhenRequired)
    );
}
