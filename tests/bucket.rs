//! Bucket-management integration tests against a loopback HTTP server.
//!
//! These tests assert the wire request (method, path, subresource, headers,
//! body, V4 signature) for native OSS bucket operations. They use synthetic
//! credentials and never touch a real OSS endpoint.

use std::sync::{Arc, Mutex};

use oss_native_sdk::{
    ApplyServerSideEncryptionByDefault, BucketAcl, BucketEncryptionRule, BucketTag, Client,
    CorsConfiguration, CorsMethod, CorsRule, Credentials, EncryptionAlgorithm, Error,
    KmsDataEncryption, LifecycleAbortMultipartUpload, LifecycleConfiguration, LifecycleExpiration,
    LifecycleFilter, LifecycleNot, LifecycleRule, LifecycleStatus, LifecycleTransition,
    LoggingEnabled, NoncurrentVersionExpiration, NoncurrentVersionTransition,
    PublicAccessBlockConfiguration, StorageClass, UnknownPhase, VersioningStatus,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const AK: &str = "test-access-key-id";
const SK: &str = "test-secret";
const BUCKET: &str = "bucket-name";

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
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').expect("header line");
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse().unwrap();
        }
        headers.push((name.to_owned(), value.to_owned()));
    }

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

fn no_content() -> String {
    response("204 No Content", &[], "")
}

/// Recompute the V4 signature from the transmitted request, independently of
/// the SDK implementation.
fn sign_with(
    request: &Recorded,
    method: &str,
    canonical_path: &str,
    additional: &[&str],
) -> String {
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
    authorization
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn md5_base64(body: &[u8]) -> String {
    use md5::{Digest, Md5};
    base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        Md5::digest(body),
    )
}

fn assert_signed(request: &Recorded, method: &str, canonical_path: &str, additional: &[&str]) {
    assert_eq!(
        request.authorization(),
        sign_with(request, method, canonical_path, additional),
        "V4 signature mismatch for {}",
        request.request_line
    );
    assert!(!request.authorization().contains(SK));
}

fn assert_invalid(result: Result<(), Error>) {
    assert!(matches!(result, Err(Error::InvalidInput(_))), "{result:?}");
}

#[tokio::test]
async fn describe_regions_is_a_signed_service_level_query() {
    let server = mock(vec![ok(
        &[("x-oss-request-id", "regions-1")],
        r#"<RegionInfoList>
  <RegionInfo>
    <Region>oss-cn-hangzhou</Region>
    <InternetEndpoint>oss-cn-hangzhou.aliyuncs.com</InternetEndpoint>
    <InternalEndpoint>oss-cn-hangzhou-internal.aliyuncs.com</InternalEndpoint>
    <AccelerateEndpoint>oss-accelerate.aliyuncs.com</AccelerateEndpoint>
  </RegionInfo>
  <RegionInfo>
    <Region>oss-cn-shanghai</Region>
    <InternetEndpoint>oss-cn-shanghai.aliyuncs.com</InternetEndpoint>
  </RegionInfo>
</RegionInfoList>"#,
    )])
    .await;

    let result = server
        .client
        .describe_regions()
        .regions("oss-cn-hangzhou")
        .send()
        .await
        .unwrap();
    assert_eq!(result.regions.len(), 2);
    assert_eq!(result.regions[0].region.as_deref(), Some("oss-cn-hangzhou"));
    assert_eq!(
        result.regions[0].internet_endpoint.as_deref(),
        Some("oss-cn-hangzhou.aliyuncs.com")
    );
    assert_eq!(result.regions[1].region.as_deref(), Some("oss-cn-shanghai"));
    assert_eq!(result.diagnostics.request_id.as_deref(), Some("regions-1"));

    {
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests[0].method(), "GET");
        assert_eq!(requests[0].path(), "/?regions=oss-cn-hangzhou");
        assert!(requests[0].header("content-length").is_none());
        assert_signed(&requests[0], "GET", "/", &[]);

        // Bad filter is rejected before any request is sent.
    }
    let invalid = server
        .client
        .describe_regions()
        .regions("")
        .send()
        .await
        .map(|_| ());
    assert_invalid(invalid);
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn get_bucket_info_parses_typed_bucket_fields() {
    let server = mock(vec![ok(
        &[("x-oss-request-id", "info-1")],
        r#"<BucketInfo>
  <Bucket>
    <AccessMonitor>Enabled</AccessMonitor>
    <CreationDate>2013-07-31T10:56:21.000Z</CreationDate>
    <ExtranetEndpoint>oss-cn-hangzhou.aliyuncs.com</ExtranetEndpoint>
    <IntranetEndpoint>oss-cn-hangzhou-internal.aliyuncs.com</IntranetEndpoint>
    <Location>oss-cn-hangzhou</Location>
    <StorageClass>Standard</StorageClass>
    <TransferAcceleration>Disabled</TransferAcceleration>
    <CrossRegionReplication>Disabled</CrossRegionReplication>
    <DataRedundancyType>LRS</DataRedundancyType>
    <Name>bucket-name</Name>
    <ResourceGroupId>rg-example</ResourceGroupId>
    <Owner><DisplayName>owner</DisplayName><ID>1001</ID></Owner>
    <AccessControlList><Grant>private</Grant></AccessControlList>
    <ServerSideEncryptionRule>
      <SSEAlgorithm>KMS</SSEAlgorithm>
      <KMSMasterKeyID>key-1</KMSMasterKeyID>
      <KMSDataEncryption>SM4</KMSDataEncryption>
    </ServerSideEncryptionRule>
    <Versioning>Enabled</Versioning>
    <BucketPolicy><LogBucket>logs</LogBucket><LogPrefix>log/</LogPrefix></BucketPolicy>
    <Comment>example</Comment>
    <BlockPublicAccess>true</BlockPublicAccess>
  </Bucket>
</BucketInfo>"#,
    )])
    .await;

    let result = server.client.get_bucket_info(BUCKET).await.unwrap();
    let info = result.info;
    assert_eq!(info.name.as_deref(), Some("bucket-name"));
    assert_eq!(info.location.as_deref(), Some("oss-cn-hangzhou"));
    assert_eq!(info.storage_class, Some(StorageClass::Standard));
    assert_eq!(info.acl, Some(BucketAcl::Private));
    assert_eq!(info.versioning, Some(VersioningStatus::Enabled));
    assert_eq!(info.owner.as_ref().unwrap().id.as_deref(), Some("1001"));
    assert_eq!(
        info.sse.as_ref().unwrap().sse_algorithm.as_deref(),
        Some("KMS")
    );
    assert_eq!(
        info.sse.as_ref().unwrap().kms_master_key_id.as_deref(),
        Some("key-1")
    );
    assert_eq!(
        info.bucket_policy.as_ref().unwrap().log_bucket.as_deref(),
        Some("logs")
    );
    assert_eq!(info.block_public_access, Some(true));
    assert_eq!(result.diagnostics.request_id.as_deref(), Some("info-1"));

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests[0].method(), "GET");
    assert_eq!(requests[0].path(), "/bucket-name/?bucketInfo");
    assert_signed(&requests[0], "GET", "/bucket-name/", &[]);
}

#[tokio::test]
async fn bucket_location_and_stat_are_typed() {
    let server = mock(vec![
        ok(
            &[],
            "<LocationConstraint>oss-cn-hangzhou</LocationConstraint>",
        ),
        ok(
            &[],
            r#"<BucketStat>
  <Storage>1024</Storage>
  <ObjectCount>7</ObjectCount>
  <MultipartUploadCount>2</MultipartUploadCount>
  <MultipartPartCount>3</MultipartPartCount>
  <DeleteMarkerCount>1</DeleteMarkerCount>
  <LastModifiedTime>1700000000</LastModifiedTime>
  <StandardStorage>1000</StandardStorage>
  <InfrequentAccessStorage>24</InfrequentAccessStorage>
</BucketStat>"#,
        ),
    ])
    .await;

    let location = server.client.get_bucket_location(BUCKET).await.unwrap();
    assert_eq!(location.location.as_deref(), Some("oss-cn-hangzhou"));

    let stat = server.client.get_bucket_stat(BUCKET).await.unwrap();
    assert_eq!(stat.storage, Some(1024));
    assert_eq!(stat.object_count, Some(7));
    assert_eq!(stat.multipart_upload_count, Some(2));
    assert_eq!(stat.multipart_part_count, Some(3));
    assert_eq!(stat.delete_marker_count, Some(1));
    assert_eq!(stat.last_modified_time, Some(1_700_000_000));
    assert_eq!(stat.standard_storage, Some(1000));
    assert_eq!(stat.infrequent_access_storage, Some(24));

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests[0].path(), "/bucket-name/?location");
    assert_eq!(requests[1].path(), "/bucket-name/?stat");
    assert_signed(&requests[0], "GET", "/bucket-name/", &[]);
    assert_signed(&requests[1], "GET", "/bucket-name/", &[]);
}

#[tokio::test]
async fn create_bucket_sends_typed_configuration_headers_and_body() {
    let server = mock(vec![ok(&[("location", "/bucket-name/")], "")]).await;

    let result = server
        .client
        .create_bucket(BUCKET)
        .storage_class(StorageClass::Archive)
        .data_redundancy(oss_native_sdk::DataRedundancy::Zrs)
        .acl(BucketAcl::Private)
        .resource_group_id("rg-example")
        .send()
        .await
        .unwrap();
    assert_eq!(result.location.as_deref(), Some("/bucket-name/"));

    {
        let requests = server.requests.lock().unwrap();
        let request = &requests[0];
        assert_eq!(request.method(), "PUT");
        assert_eq!(request.path(), "/bucket-name/");
        assert_eq!(request.header("x-oss-acl"), Some("private"));
        assert_eq!(
            request.header("x-oss-resource-group-id"),
            Some("rg-example")
        );
        assert_eq!(
            String::from_utf8(request.body.clone()).unwrap(),
            "<CreateBucketConfiguration><StorageClass>Archive</StorageClass><DataRedundancyType>ZRS</DataRedundancyType></CreateBucketConfiguration>"
        );
        assert_eq!(
            request.header("content-md5"),
            Some(md5_base64(&request.body).as_str())
        );
        assert_signed(request, "PUT", "/bucket-name/", &["content-length"]);

        // Unknown storage class / ACL are rejected locally.
    }
    assert_invalid(
        server
            .client
            .create_bucket(BUCKET)
            .storage_class(StorageClass::Unknown)
            .send()
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .create_bucket(BUCKET)
            .acl(BucketAcl::Unknown)
            .send()
            .await
            .map(|_| ()),
    );
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn delete_bucket_is_a_single_empty_delete() {
    let server = mock(vec![no_content()]).await;
    let result = server.client.delete_bucket(BUCKET).await.unwrap();
    assert_eq!(result.bucket, BUCKET);

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests[0].method(), "DELETE");
    assert_eq!(requests[0].path(), "/bucket-name/");
    assert!(requests[0].header("content-length").is_none());
    assert!(requests[0].body.is_empty());
    assert_signed(&requests[0], "DELETE", "/bucket-name/", &[]);
}

#[tokio::test]
async fn get_and_put_bucket_acl_use_x_oss_acl_header() {
    let server = mock(vec![
        ok(
            &[],
            r#"<AccessControlPolicy>
  <Owner><ID>1001</ID><DisplayName>owner</DisplayName></Owner>
  <AccessControlList><Grant>public-read</Grant></AccessControlList>
</AccessControlPolicy>"#,
        ),
        ok(&[], ""),
    ])
    .await;

    let acl = server.client.get_bucket_acl(BUCKET).await.unwrap();
    assert_eq!(acl.acl, BucketAcl::PublicRead);
    assert_eq!(acl.raw_acl.as_deref(), Some("public-read"));
    assert_eq!(acl.owner.as_ref().unwrap().id.as_deref(), Some("1001"));

    let put = server
        .client
        .put_bucket_acl(BUCKET, BucketAcl::PublicReadWrite)
        .await
        .unwrap();
    assert_eq!(put.acl, BucketAcl::PublicReadWrite);

    {
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests[0].path(), "/bucket-name/?acl");
        assert_signed(&requests[0], "GET", "/bucket-name/", &[]);
        assert_eq!(requests[1].method(), "PUT");
        assert_eq!(requests[1].path(), "/bucket-name/?acl");
        assert_eq!(requests[1].header("x-oss-acl"), Some("public-read-write"));
        assert!(!requests[1].header("x-oss-acl").unwrap().contains("unknown"));
        assert_signed(&requests[1], "PUT", "/bucket-name/", &["content-length"]);
    }
    assert_invalid(
        server
            .client
            .put_bucket_acl(BUCKET, BucketAcl::Unknown)
            .await
            .map(|_| ()),
    );
    assert_eq!(server.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn put_bucket_versioning_sends_documented_status_body() {
    let server = mock(vec![ok(&[], "")]).await;
    let result = server
        .client
        .put_bucket_versioning(BUCKET, VersioningStatus::Suspended)
        .await
        .unwrap();
    assert_eq!(result.status, VersioningStatus::Suspended);

    {
        let requests = server.requests.lock().unwrap();
        let request = &requests[0];
        assert_eq!(request.method(), "PUT");
        assert_eq!(request.path(), "/bucket-name/?versioning");
        assert_eq!(
            String::from_utf8(request.body.clone()).unwrap(),
            "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>"
        );
        assert_eq!(
            request.header("content-md5"),
            Some(md5_base64(&request.body).as_str())
        );
        assert_signed(request, "PUT", "/bucket-name/", &["content-length"]);
    }
    for status in [VersioningStatus::NeverEnabled, VersioningStatus::Unknown] {
        assert_invalid(
            server
                .client
                .put_bucket_versioning(BUCKET, status)
                .await
                .map(|_| ()),
        );
    }
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

fn lifecycle_configuration() -> LifecycleConfiguration {
    LifecycleConfiguration {
        rules: vec![LifecycleRule {
            id: Some("rule-1".into()),
            prefix: "logs/".into(),
            status: LifecycleStatus::Enabled,
            expiration: Some(LifecycleExpiration {
                days: Some(90),
                created_before_date: None,
                expired_object_delete_marker: None,
            }),
            transitions: vec![LifecycleTransition {
                days: Some(30),
                created_before_date: None,
                storage_class: StorageClass::Ia,
                is_access_time: None,
                return_to_std_when_visit: None,
                allow_small_file: None,
            }],
            abort_multipart_upload: Some(LifecycleAbortMultipartUpload {
                days: Some(7),
                created_before_date: None,
            }),
            tags: vec![BucketTag::new("team", "storage")],
            noncurrent_version_expiration: Some(NoncurrentVersionExpiration { noncurrent_days: 5 }),
            noncurrent_version_transitions: vec![NoncurrentVersionTransition {
                noncurrent_days: 10,
                storage_class: StorageClass::Archive,
                is_access_time: None,
                return_to_std_when_visit: None,
                allow_small_file: None,
            }],
            filter: Some(LifecycleFilter {
                not: vec![LifecycleNot {
                    prefix: Some("logs/keep/".into()),
                    tag: None,
                }],
                object_size_greater_than: Some(1024),
                object_size_less_than: None,
            }),
        }],
    }
}

#[tokio::test]
async fn lifecycle_get_put_and_delete_are_closed_typed_operations() {
    let server = mock(vec![
        ok(
            &[],
            r#"<LifecycleConfiguration>
  <Rule>
    <ID>rule-1</ID>
    <Prefix>logs/</Prefix>
    <Status>Enabled</Status>
    <Expiration><Days>90</Days></Expiration>
    <Transition><Days>30</Days><StorageClass>IA</StorageClass></Transition>
    <AbortMultipartUpload><Days>7</Days></AbortMultipartUpload>
    <Tag><Key>team</Key><Value>storage</Value></Tag>
    <NoncurrentVersionExpiration><NoncurrentDays>5</NoncurrentDays></NoncurrentVersionExpiration>
    <NoncurrentVersionTransition><NoncurrentDays>10</NoncurrentDays><StorageClass>Archive</StorageClass></NoncurrentVersionTransition>
    <Filter><Not><Prefix>logs/keep/</Prefix></Not><ObjectSizeGreaterThan>1024</ObjectSizeGreaterThan></Filter>
  </Rule>
</LifecycleConfiguration>"#,
        ),
        ok(&[], ""),
        no_content(),
    ])
    .await;

    let fetched = server.client.get_bucket_lifecycle(BUCKET).await.unwrap();
    assert_eq!(fetched.configuration.rules.len(), 1);
    let rule = &fetched.configuration.rules[0];
    assert_eq!(rule.id.as_deref(), Some("rule-1"));
    assert_eq!(rule.prefix, "logs/");
    assert_eq!(rule.status, LifecycleStatus::Enabled);
    assert_eq!(rule.expiration.as_ref().unwrap().days, Some(90));
    assert_eq!(rule.transitions[0].storage_class, StorageClass::Ia);
    assert_eq!(rule.tags[0].key, "team");
    assert_eq!(
        rule.filter.as_ref().unwrap().object_size_greater_than,
        Some(1024)
    );

    server
        .client
        .put_bucket_lifecycle(BUCKET, lifecycle_configuration())
        .await
        .unwrap();
    server.client.delete_bucket_lifecycle(BUCKET).await.unwrap();

    {
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests[0].path(), "/bucket-name/?lifecycle");
        assert_signed(&requests[0], "GET", "/bucket-name/", &[]);
        assert_eq!(requests[1].method(), "PUT");
        assert_eq!(requests[1].path(), "/bucket-name/?lifecycle");
        let body = String::from_utf8(requests[1].body.clone()).unwrap();
        assert!(body.starts_with("<LifecycleConfiguration><Rule>"));
        assert!(body.contains("<Expiration><Days>90</Days></Expiration>"));
        assert!(body
            .contains("<Transition><Days>30</Days><StorageClass>IA</StorageClass></Transition>"));
        assert!(body.contains("<AbortMultipartUpload><Days>7</Days></AbortMultipartUpload>"));
        assert!(body.contains("<NoncurrentVersionExpiration><NoncurrentDays>5</NoncurrentDays></NoncurrentVersionExpiration>"));
        assert!(body.contains("<Filter><Not><Prefix>logs/keep/</Prefix></Not><ObjectSizeGreaterThan>1024</ObjectSizeGreaterThan></Filter>"));
        assert_eq!(
            requests[1].header("content-md5"),
            Some(md5_base64(&requests[1].body).as_str())
        );
        assert_signed(&requests[1], "PUT", "/bucket-name/", &["content-length"]);
        assert_eq!(requests[2].method(), "DELETE");
        assert_eq!(requests[2].path(), "/bucket-name/?lifecycle");
        assert_signed(&requests[2], "DELETE", "/bucket-name/", &[]);
    }
    // No rules, zero days, overlapping Days/CreatedBeforeDate, and Standard
    // transitions are rejected before any request.
    let mut bad = lifecycle_configuration();
    bad.rules.clear();
    assert_invalid(
        server
            .client
            .put_bucket_lifecycle(BUCKET, bad)
            .await
            .map(|_| ()),
    );
    let mut bad = lifecycle_configuration();
    bad.rules[0].expiration.as_mut().unwrap().days = Some(0);
    assert_invalid(
        server
            .client
            .put_bucket_lifecycle(BUCKET, bad)
            .await
            .map(|_| ()),
    );
    let mut bad = lifecycle_configuration();
    bad.rules[0]
        .expiration
        .as_mut()
        .unwrap()
        .created_before_date = Some("2025-01-01T00:00:00.000Z".into());
    assert_invalid(
        server
            .client
            .put_bucket_lifecycle(BUCKET, bad)
            .await
            .map(|_| ()),
    );
    let mut bad = lifecycle_configuration();
    bad.rules[0].transitions[0].storage_class = StorageClass::Standard;
    assert_invalid(
        server
            .client
            .put_bucket_lifecycle(BUCKET, bad)
            .await
            .map(|_| ()),
    );
    let mut bad = lifecycle_configuration();
    bad.rules[0].status = LifecycleStatus::Unknown;
    assert_invalid(
        server
            .client
            .put_bucket_lifecycle(BUCKET, bad)
            .await
            .map(|_| ()),
    );
    assert_eq!(server.requests.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn lifecycle_not_prefix_preserves_leading_unicode_space_on_roundtrip() {
    // A Not prefix is an object-key prefix, not free-form prose. U+00A0 is
    // Unicode whitespace that `str::trim` removes, so decoding it with
    // `child_text` would turn this exclusion into `logs/keep/` and a later
    // full-replacement PUT would silently widen the rule.
    let raw_prefix = "\u{a0}logs/keep/";
    let body = format!(
        "<LifecycleConfiguration><Rule><ID>rule-1</ID><Prefix>\u{a0}logs/</Prefix><Status>Enabled</Status><Expiration><Days>90</Days></Expiration><Filter><Not><Prefix>{raw_prefix}</Prefix></Not></Filter></Rule></LifecycleConfiguration>"
    );
    let server = mock(vec![ok(&[], &body), ok(&[], "")]).await;

    let fetched = server.client.get_bucket_lifecycle(BUCKET).await.unwrap();
    let rule = &fetched.configuration.rules[0];
    assert_eq!(rule.prefix, "\u{a0}logs/");
    assert_eq!(
        rule.filter.as_ref().unwrap().not[0].prefix.as_deref(),
        Some(raw_prefix)
    );

    server
        .client
        .put_bucket_lifecycle(BUCKET, fetched.configuration)
        .await
        .unwrap();

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests[1].method(), "PUT");
    assert_eq!(requests[1].path(), "/bucket-name/?lifecycle");
    let sent = String::from_utf8(requests[1].body.clone()).unwrap();
    assert!(
        sent.contains(&format!("<Not><Prefix>{raw_prefix}</Prefix></Not>")),
        "roundtrip lost the exact Unicode-space prefix: {sent}"
    );
    assert!(
        !sent.contains("<Not><Prefix>logs/keep/</Prefix></Not>"),
        "roundtrip trimmed the exclusion prefix: {sent}"
    );
    assert_eq!(
        requests[1].header("content-md5"),
        Some(md5_base64(&requests[1].body).as_str())
    );
    assert_signed(&requests[1], "PUT", "/bucket-name/", &["content-length"]);
}

#[tokio::test]
async fn lifecycle_decode_fails_closed_on_legacy_date() {
    // The old Go SDK wrote an absolute `<Expiration><Date>` value and can still
    // read it. The typed model does not represent Date, and PUT replaces the
    // whole configuration, so a GET must fail closed instead of returning a
    // rule whose Date would be dropped by a later PUT.
    let cases = [
        r#"<LifecycleConfiguration><Rule><ID>r</ID><Prefix></Prefix><Status>Enabled</Status><Expiration><Date>2025-01-01T00:00:00.000Z</Date></Expiration></Rule></LifecycleConfiguration>"#,
        r#"<LifecycleConfiguration><Rule><ID>r</ID><Prefix></Prefix><Status>Enabled</Status><AbortMultipartUpload><Date>2025-01-01T00:00:00.000Z</Date></AbortMultipartUpload></Rule></LifecycleConfiguration>"#,
    ];
    for body in cases {
        let server = mock(vec![ok(&[], body)]).await;
        let error = server
            .client
            .get_bucket_lifecycle(BUCKET)
            .await
            .unwrap_err();
        let unknown = error.unknown().expect("unsupported Date must be a decode");
        assert_eq!(unknown.phase, UnknownPhase::Decode);
        assert!(
            unknown.detail.contains("unsupported"),
            "detail should identify the unsupported element: {}",
            unknown.detail
        );
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn lifecycle_decode_fails_closed_on_other_unmodeled_rule_elements() {
    // Full replacement makes any unmodeled rule element destructive on the
    // next PUT, so decoding must not silently strip it. `AtimeBase` is the one
    // documented read-only annotation that is safe to ignore.
    let cases = [
        r#"<LifecycleConfiguration><Rule><ID>r</ID><Prefix></Prefix><Status>Enabled</Status><Expiration><Days>1</Days></Expiration><FutureAction/></Rule></LifecycleConfiguration>"#,
        r#"<LifecycleConfiguration><Rule><ID>r</ID><Prefix></Prefix><Status>Enabled</Status><Expiration><Days>1</Days><FutureField>x</FutureField></Expiration></Rule></LifecycleConfiguration>"#,
        r#"<LifecycleConfiguration><Rule><ID>r</ID><Prefix></Prefix><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule><FutureRule/></LifecycleConfiguration>"#,
    ];
    for body in cases {
        let server = mock(vec![ok(&[], body)]).await;
        let error = server
            .client
            .get_bucket_lifecycle(BUCKET)
            .await
            .unwrap_err();
        let unknown = error.unknown().expect("unmodeled element must be a decode");
        assert_eq!(unknown.phase, UnknownPhase::Decode);
        assert!(unknown.detail.contains("unsupported"));
    }
}

#[tokio::test]
async fn lifecycle_decode_rejects_nested_elements_in_scalars() {
    for fields in [
        "<Prefix><FuturePrefix>logs/</FuturePrefix></Prefix><Expiration><Days>90</Days></Expiration>",
        "<Prefix/><Expiration><Days>9<FutureSetting/>0</Days></Expiration>",
        "<Prefix/><Expiration><Days>90</Days></Expiration><Tag><Key>team</Key><Value>st<FutureValue/>orage</Value></Tag>",
        "<Prefix/><Expiration><Days>90</Days></Expiration><Filter><Not><Prefix>lo<Tag/>gs/</Prefix></Not></Filter>",
        "<Prefix/><Expiration><Days>90</Days></Expiration><AtimeBase>1631698332<FutureField/></AtimeBase>",
    ] {
        let body = format!(
            "<LifecycleConfiguration><Rule><Status>Enabled</Status>{fields}</Rule></LifecycleConfiguration>"
        );
        let server = mock(vec![ok(&[], &body)]).await;
        // Do not return a typed rule whose scalar would change on PUT.
        let error = server
            .client
            .get_bucket_lifecycle(BUCKET)
            .await
            .expect_err(&body);
        assert_eq!(error.unknown().unwrap().phase, UnknownPhase::Decode);
    }
}

#[tokio::test]
async fn lifecycle_decode_rejects_duplicate_singletons() {
    for fields in [
        "<Status>Disabled</Status><Expiration><Days>90</Days></Expiration>",
        "<Expiration><Days>90</Days></Expiration><Expiration><Days>1</Days></Expiration>",
        "<Expiration><Days>90</Days><Days>1</Days></Expiration>",
        "<Expiration><Days>90</Days></Expiration><Filter><ObjectSizeGreaterThan>1024</ObjectSizeGreaterThan><ObjectSizeGreaterThan>2048</ObjectSizeGreaterThan></Filter>",
        "<Expiration><Days>90</Days></Expiration><Tag><Key>team</Key><Value>storage</Value><Value/></Tag>",
        "<Expiration><Days>90</Days></Expiration><Filter><Not><Prefix>keep/</Prefix><Tag><Key>hold</Key><Value>true</Value></Tag><Tag><Key>tier</Key><Value>hot</Value></Tag></Not></Filter>",
    ] {
        let body = format!(
            "<LifecycleConfiguration><Rule><Prefix/><Status>Enabled</Status>{fields}</Rule></LifecycleConfiguration>"
        );
        let server = mock(vec![ok(&[], &body)]).await;
        // Do not select one occurrence and silently drop the other on PUT.
        let error = server
            .client
            .get_bucket_lifecycle(BUCKET)
            .await
            .expect_err(&body);
        assert_eq!(error.unknown().unwrap().phase, UnknownPhase::Decode);
    }
}

#[tokio::test]
async fn lifecycle_roundtrip_preserves_repeatable_elements() {
    let body = r#"<LifecycleConfiguration>
    <Rule>
        <ID>rule-1</ID><Prefix>logs/</Prefix><Status>Enabled</Status>
        <Transition><Days>30</Days><StorageClass>IA</StorageClass></Transition>
        <Transition><Days>60</Days><StorageClass>Archive</StorageClass></Transition>
        <Tag><Key>team</Key><Value>storage</Value></Tag>
        <Tag><Key>tier</Key><Value>cold</Value></Tag>
        <NoncurrentVersionTransition><NoncurrentDays>10</NoncurrentDays><StorageClass>IA</StorageClass></NoncurrentVersionTransition>
        <NoncurrentVersionTransition><NoncurrentDays>40</NoncurrentDays><StorageClass>Archive</StorageClass></NoncurrentVersionTransition>
        <Filter><Not><Prefix>logs/keep/</Prefix></Not><Not><Prefix>logs/hot/</Prefix></Not></Filter>
    </Rule>
    <Rule>
        <ID>rule-2</ID><Prefix>reports/</Prefix><Status>Enabled</Status>
        <Transition><Days>30</Days><StorageClass>IA</StorageClass><IsAccessTime>true</IsAccessTime><ReturnToStdWhenVisit>false</ReturnToStdWhenVisit></Transition>
        <AtimeBase>1631698332</AtimeBase>
    </Rule>
</LifecycleConfiguration>"#;
    let server = mock(vec![ok(&[], body), ok(&[], "")]).await;

    let fetched = server.client.get_bucket_lifecycle(BUCKET).await.unwrap();
    server
        .client
        .put_bucket_lifecycle(BUCKET, fetched.configuration)
        .await
        .unwrap();

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests[1].method(), "PUT");
    let expected = body
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("<AtimeBase>"))
        .collect::<String>();
    assert_eq!(requests[1].body, expected.as_bytes());
}

#[tokio::test]
async fn lifecycle_same_action_overlap_header_is_explicit_and_omitted_by_default() {
    // `x-oss-allow-same-action-overlap: true` is the documented opt-in for
    // overlapping prefixes. The default call must omit it so OSS keeps its
    // default (false); only the explicitly named method sends it.
    let server = mock(vec![ok(&[], ""), ok(&[], "")]).await;

    server
        .client
        .put_bucket_lifecycle(BUCKET, lifecycle_configuration())
        .await
        .unwrap();
    server
        .client
        .put_bucket_lifecycle_allow_same_action_overlap(BUCKET, lifecycle_configuration())
        .await
        .unwrap();

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests[0].method(), "PUT");
    assert_eq!(requests[0].path(), "/bucket-name/?lifecycle");
    assert_eq!(requests[0].header("x-oss-allow-same-action-overlap"), None);
    assert_eq!(requests[1].method(), "PUT");
    assert_eq!(requests[1].path(), "/bucket-name/?lifecycle");
    assert_eq!(
        requests[1].header("x-oss-allow-same-action-overlap"),
        Some("true")
    );
    assert_eq!(requests[0].body, requests[1].body);
    for request in requests.iter() {
        assert_eq!(
            request.header("content-md5"),
            Some(md5_base64(&request.body).as_str())
        );
        assert_signed(request, "PUT", "/bucket-name/", &["content-length"]);
    }
}

fn cors_configuration() -> CorsConfiguration {
    CorsConfiguration {
        rules: vec![CorsRule {
            allowed_origins: vec!["https://example.com".into()],
            allowed_methods: vec![CorsMethod::Get, CorsMethod::Put],
            allowed_headers: vec!["Authorization".into()],
            expose_headers: vec!["ETag".into()],
            max_age_seconds: Some(600),
        }],
        response_vary: Some(true),
    }
}

#[tokio::test]
async fn cors_get_put_and_delete_are_closed_typed_operations() {
    let server = mock(vec![
        ok(
            &[],
            r#"<CORSConfiguration>
  <CORSRule>
    <AllowedOrigin>https://example.com</AllowedOrigin>
    <AllowedMethod>GET</AllowedMethod>
    <AllowedHeader>Authorization</AllowedHeader>
    <ExposeHeader>ETag</ExposeHeader>
    <MaxAgeSeconds>600</MaxAgeSeconds>
  </CORSRule>
  <ResponseVary>true</ResponseVary>
</CORSConfiguration>"#,
        ),
        ok(&[], ""),
        no_content(),
    ])
    .await;

    let fetched = server.client.get_bucket_cors(BUCKET).await.unwrap();
    assert_eq!(fetched.configuration.rules.len(), 1);
    assert_eq!(
        fetched.configuration.rules[0].allowed_methods,
        vec![CorsMethod::Get]
    );
    assert_eq!(fetched.configuration.response_vary, Some(true));

    server
        .client
        .put_bucket_cors(BUCKET, cors_configuration())
        .await
        .unwrap();
    server.client.delete_bucket_cors(BUCKET).await.unwrap();

    {
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests[0].path(), "/bucket-name/?cors");
        assert_signed(&requests[0], "GET", "/bucket-name/", &[]);
        assert_eq!(requests[1].path(), "/bucket-name/?cors");
        let body = String::from_utf8(requests[1].body.clone()).unwrap();
        assert!(body.starts_with("<CORSConfiguration><CORSRule>"));
        assert!(body.contains("<AllowedOrigin>https://example.com</AllowedOrigin>"));
        assert!(body.contains("<AllowedMethod>GET</AllowedMethod>"));
        assert!(body.contains("<AllowedMethod>PUT</AllowedMethod>"));
        assert!(body.ends_with("<ResponseVary>true</ResponseVary></CORSConfiguration>"));
        assert_signed(&requests[1], "PUT", "/bucket-name/", &["content-length"]);
        assert_eq!(requests[2].path(), "/bucket-name/?cors");
        assert_eq!(requests[2].method(), "DELETE");
        assert_signed(&requests[2], "DELETE", "/bucket-name/", &[]);
    }
    let mut bad = cors_configuration();
    bad.rules.clear();
    assert_invalid(server.client.put_bucket_cors(BUCKET, bad).await.map(|_| ()));
    let mut bad = cors_configuration();
    bad.rules[0].allowed_methods = vec![CorsMethod::Unknown];
    assert_invalid(server.client.put_bucket_cors(BUCKET, bad).await.map(|_| ()));
    let mut bad = cors_configuration();
    bad.rules[0].allowed_origins = vec!["https://*.example.*".into()];
    assert_invalid(server.client.put_bucket_cors(BUCKET, bad).await.map(|_| ()));
    let mut bad = cors_configuration();
    bad.rules[0].allowed_headers = vec!["bad<header>".into()];
    assert_invalid(server.client.put_bucket_cors(BUCKET, bad).await.map(|_| ()));
    let mut bad = cors_configuration();
    bad.rules = vec![cors_configuration().rules.remove(0); 21];
    assert_invalid(server.client.put_bucket_cors(BUCKET, bad).await.map(|_| ()));
    assert_eq!(server.requests.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn logging_get_put_and_delete_are_closed_typed_operations() {
    let server = mock(vec![
        ok(
            &[],
            "<BucketLoggingStatus><LoggingEnabled><TargetBucket>logs</TargetBucket><TargetPrefix>log/</TargetPrefix><LoggingRole>AliyunOSSLoggingDefaultRole</LoggingRole></LoggingEnabled></BucketLoggingStatus>",
        ),
        ok(&[], ""),
        no_content(),
    ])
    .await;

    let fetched = server.client.get_bucket_logging(BUCKET).await.unwrap();
    let enabled = fetched.status.logging_enabled.unwrap();
    assert_eq!(enabled.target_bucket, "logs");
    assert_eq!(enabled.target_prefix.as_deref(), Some("log/"));
    assert_eq!(
        enabled.logging_role.as_deref(),
        Some("AliyunOSSLoggingDefaultRole")
    );

    server
        .client
        .put_bucket_logging(
            BUCKET,
            LoggingEnabled {
                target_bucket: "target-bucket".into(),
                target_prefix: Some("prefix/".into()),
                logging_role: None,
            },
        )
        .await
        .unwrap();
    server.client.delete_bucket_logging(BUCKET).await.unwrap();

    {
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests[0].path(), "/bucket-name/?logging");
        assert_signed(&requests[0], "GET", "/bucket-name/", &[]);
        assert_eq!(requests[1].path(), "/bucket-name/?logging");
        let body = String::from_utf8(requests[1].body.clone()).unwrap();
        assert_eq!(
            body,
            "<BucketLoggingStatus><LoggingEnabled><TargetBucket>target-bucket</TargetBucket><TargetPrefix>prefix/</TargetPrefix></LoggingEnabled></BucketLoggingStatus>"
        );
        assert_signed(&requests[1], "PUT", "/bucket-name/", &["content-length"]);
        assert_eq!(requests[2].path(), "/bucket-name/?logging");
        assert_eq!(requests[2].method(), "DELETE");
        assert_signed(&requests[2], "DELETE", "/bucket-name/", &[]);
    }
    assert_invalid(
        server
            .client
            .put_bucket_logging(
                BUCKET,
                LoggingEnabled {
                    target_bucket: "Invalid_Bucket".into(),
                    target_prefix: None,
                    logging_role: None,
                },
            )
            .await
            .map(|_| ()),
    );
    assert_eq!(server.requests.lock().unwrap().len(), 3);
}

fn encryption_rule() -> BucketEncryptionRule {
    BucketEncryptionRule {
        apply_server_side_encryption_by_default: ApplyServerSideEncryptionByDefault {
            sse_algorithm: EncryptionAlgorithm::Kms,
            kms_master_key_id: Some("key-1".into()),
            kms_data_encryption: Some(KmsDataEncryption::Sm4),
        },
    }
}

#[tokio::test]
async fn encryption_get_put_and_delete_are_closed_typed_operations() {
    let server = mock(vec![
        ok(
            &[],
            "<ServerSideEncryptionRule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></ServerSideEncryptionRule>",
        ),
        ok(&[], ""),
        no_content(),
    ])
    .await;

    let fetched = server.client.get_bucket_encryption(BUCKET).await.unwrap();
    assert_eq!(
        fetched
            .rule
            .apply_server_side_encryption_by_default
            .sse_algorithm,
        EncryptionAlgorithm::Aes256
    );

    server
        .client
        .put_bucket_encryption(BUCKET, encryption_rule())
        .await
        .unwrap();
    server
        .client
        .delete_bucket_encryption(BUCKET)
        .await
        .unwrap();

    {
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests[0].path(), "/bucket-name/?encryption");
        assert_signed(&requests[0], "GET", "/bucket-name/", &[]);
        assert_eq!(requests[1].path(), "/bucket-name/?encryption");
        let body = String::from_utf8(requests[1].body.clone()).unwrap();
        assert!(body.starts_with("<ServerSideEncryptionRule><ApplyServerSideEncryptionByDefault>"));
        assert!(body.contains("<SSEAlgorithm>KMS</SSEAlgorithm>"));
        assert!(body.contains("<KMSDataEncryption>SM4</KMSDataEncryption>"));
        assert!(body.contains("<KMSMasterKeyID>key-1</KMSMasterKeyID>"));
        assert_signed(&requests[1], "PUT", "/bucket-name/", &["content-length"]);
        assert_eq!(requests[2].path(), "/bucket-name/?encryption");
        assert_eq!(requests[2].method(), "DELETE");
        assert_signed(&requests[2], "DELETE", "/bucket-name/", &[]);
    }
    let mut bad = encryption_rule();
    bad.apply_server_side_encryption_by_default.sse_algorithm = EncryptionAlgorithm::Aes256;
    assert_invalid(
        server
            .client
            .put_bucket_encryption(BUCKET, bad)
            .await
            .map(|_| ()),
    );
    let mut bad = encryption_rule();
    bad.apply_server_side_encryption_by_default.sse_algorithm = EncryptionAlgorithm::Aes256;
    bad.apply_server_side_encryption_by_default
        .kms_data_encryption = None;
    bad.apply_server_side_encryption_by_default
        .kms_master_key_id = None;
    bad.apply_server_side_encryption_by_default
        .kms_data_encryption = Some(KmsDataEncryption::Sm4);
    assert_invalid(
        server
            .client
            .put_bucket_encryption(BUCKET, bad)
            .await
            .map(|_| ()),
    );
    assert_eq!(server.requests.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn tags_get_put_and_delete_are_closed_typed_operations() {
    let server = mock(vec![
        ok(
            &[],
            "<Tagging><TagSet><Tag><Key>team</Key><Value>storage</Value></Tag></TagSet></Tagging>",
        ),
        ok(&[], ""),
        no_content(),
    ])
    .await;

    let fetched = server.client.get_bucket_tags(BUCKET).await.unwrap();
    assert_eq!(fetched.tags.len(), 1);
    assert_eq!(fetched.tags[0].key, "team");
    assert_eq!(fetched.tags[0].value, "storage");

    server
        .client
        .put_bucket_tags(
            BUCKET,
            vec![BucketTag::new("key1", "value1"), BucketTag::new("key2", "")],
        )
        .await
        .unwrap();
    server.client.delete_bucket_tags(BUCKET).await.unwrap();

    {
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests[0].path(), "/bucket-name/?tagging");
        assert_signed(&requests[0], "GET", "/bucket-name/", &[]);
        assert_eq!(requests[1].path(), "/bucket-name/?tagging");
        let body = String::from_utf8(requests[1].body.clone()).unwrap();
        assert_eq!(
            body,
            "<Tagging><TagSet><Tag><Key>key1</Key><Value>value1</Value></Tag><Tag><Key>key2</Key><Value></Value></Tag></TagSet></Tagging>"
        );
        assert_signed(&requests[1], "PUT", "/bucket-name/", &["content-length"]);
        assert_eq!(requests[2].method(), "DELETE");
        assert_eq!(requests[2].path(), "/bucket-name/?tagging");
        assert_signed(&requests[2], "DELETE", "/bucket-name/", &[]);
    }
    // Empty/too many tags, bad key prefixes, and oversized values are local
    // rejections.
    let many = (0..21)
        .map(|index| BucketTag::new(format!("k{index}"), "v"))
        .collect::<Vec<_>>();
    assert_invalid(
        server
            .client
            .put_bucket_tags(BUCKET, many)
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .put_bucket_tags(BUCKET, vec![BucketTag::new("", "v")])
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .put_bucket_tags(BUCKET, vec![BucketTag::new("https://x", "v")])
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .put_bucket_tags(BUCKET, vec![BucketTag::new("k", "v".repeat(129))])
            .await
            .map(|_| ()),
    );
    assert_eq!(server.requests.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn policy_get_put_and_delete_are_closed_validated_json_operations() {
    let policy = r#"{"Version":"1","Statement":[{"Effect":"Deny","Action":["oss:GetObject"],"Principal":["1001"],"Resource":["acs:oss:*:1001:*/*"]}]}"#;
    let server = mock(vec![
        ok(&[("content-type", "application/json")], policy),
        ok(&[], ""),
        no_content(),
    ])
    .await;

    let fetched = server.client.get_bucket_policy(BUCKET).await.unwrap();
    assert_eq!(fetched.policy, policy);

    server
        .client
        .put_bucket_policy(BUCKET, policy.to_owned())
        .await
        .unwrap();
    server.client.delete_bucket_policy(BUCKET).await.unwrap();

    {
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests[0].path(), "/bucket-name/?policy");
        assert_signed(&requests[0], "GET", "/bucket-name/", &[]);
        assert_eq!(requests[1].path(), "/bucket-name/?policy");
        assert_eq!(requests[1].header("content-type"), Some("application/json"));
        assert_eq!(requests[1].body, policy.as_bytes());
        assert_eq!(
            requests[1].header("content-md5"),
            Some(md5_base64(&requests[1].body).as_str())
        );
        assert_signed(&requests[1], "PUT", "/bucket-name/", &["content-length"]);
        assert_eq!(requests[2].method(), "DELETE");
        assert_eq!(requests[2].path(), "/bucket-name/?policy");
        assert_signed(&requests[2], "DELETE", "/bucket-name/", &[]);
    }
    for bad in [
        "not json".to_owned(),
        "[]".to_owned(),
        r#"{"Statement":[]}"#.to_owned(),
        r#"{"Version":"1"}"#.to_owned(),
        r#"{"Version":"1","Statement":[{"Effect":"Maybe"}]}"#.to_owned(),
        format!(
            r#"{{"Version":"1","Statement":[],"Pad":"{}"}}"#,
            "x".repeat(16_384)
        ),
    ] {
        assert_invalid(
            server
                .client
                .put_bucket_policy(BUCKET, bad)
                .await
                .map(|_| ()),
        );
    }
    assert_eq!(server.requests.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn public_access_block_get_put_and_delete_are_closed_typed_operations() {
    let server = mock(vec![
        ok(
            &[],
            "<PublicAccessBlockConfiguration><BlockPublicAccess>true</BlockPublicAccess></PublicAccessBlockConfiguration>",
        ),
        ok(&[], ""),
        no_content(),
    ])
    .await;

    let fetched = server
        .client
        .get_bucket_public_access_block(BUCKET)
        .await
        .unwrap();
    assert!(fetched.configuration.block_public_access);

    server
        .client
        .put_bucket_public_access_block(BUCKET, PublicAccessBlockConfiguration::new(false))
        .await
        .unwrap();
    server
        .client
        .delete_bucket_public_access_block(BUCKET)
        .await
        .unwrap();

    let requests = server.requests.lock().unwrap();
    assert_eq!(requests[0].path(), "/bucket-name/?publicAccessBlock");
    assert_signed(&requests[0], "GET", "/bucket-name/", &[]);
    assert_eq!(requests[1].path(), "/bucket-name/?publicAccessBlock");
    assert_eq!(
        String::from_utf8(requests[1].body.clone()).unwrap(),
        "<PublicAccessBlockConfiguration><BlockPublicAccess>false</BlockPublicAccess></PublicAccessBlockConfiguration>"
    );
    assert_signed(&requests[1], "PUT", "/bucket-name/", &["content-length"]);
    assert_eq!(requests[2].method(), "DELETE");
    assert_eq!(requests[2].path(), "/bucket-name/?publicAccessBlock");
    assert_signed(&requests[2], "DELETE", "/bucket-name/", &[]);

    // Constructing through Default is removed: `false` is an explicit security
    // decision, not the SDK default.
    assert!(!PublicAccessBlockConfiguration::new(false).block_public_access);
    assert!(PublicAccessBlockConfiguration::new(true).block_public_access);
}

#[tokio::test]
async fn every_bucket_operation_rejects_invalid_bucket_before_network() {
    let server = mock(Vec::new()).await;
    assert_invalid(
        server
            .client
            .get_bucket_info("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .get_bucket_location("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .get_bucket_stat("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .create_bucket("Invalid_Bucket")
            .send()
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .delete_bucket("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .get_bucket_acl("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .put_bucket_acl("Invalid_Bucket", BucketAcl::Private)
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .put_bucket_versioning("Invalid_Bucket", VersioningStatus::Enabled)
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .get_bucket_lifecycle("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .put_bucket_lifecycle("Invalid_Bucket", lifecycle_configuration())
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .delete_bucket_lifecycle("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .get_bucket_cors("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .put_bucket_cors("Invalid_Bucket", cors_configuration())
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .delete_bucket_cors("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .get_bucket_logging("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .put_bucket_logging(
                "Invalid_Bucket",
                LoggingEnabled {
                    target_bucket: "target-bucket".into(),
                    target_prefix: None,
                    logging_role: None,
                },
            )
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .delete_bucket_logging("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .get_bucket_encryption("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .put_bucket_encryption("Invalid_Bucket", encryption_rule())
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .delete_bucket_encryption("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .get_bucket_tags("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .put_bucket_tags("Invalid_Bucket", vec![BucketTag::new("k", "v")])
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .delete_bucket_tags("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .get_bucket_policy("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .put_bucket_policy(
                "Invalid_Bucket",
                r#"{"Version":"1","Statement":[]}"#.to_owned(),
            )
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .delete_bucket_policy("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .get_bucket_public_access_block("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .put_bucket_public_access_block(
                "Invalid_Bucket",
                PublicAccessBlockConfiguration::new(true),
            )
            .await
            .map(|_| ()),
    );
    assert_invalid(
        server
            .client
            .delete_bucket_public_access_block("Invalid_Bucket")
            .await
            .map(|_| ()),
    );
    assert!(server.requests.lock().unwrap().is_empty());
}
