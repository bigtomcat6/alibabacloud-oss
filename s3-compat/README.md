# oss-s3-compat

A deliberately thin configuration layer for using the **official AWS SDK for
Rust** (`aws-sdk-s3`) against:

- a generic S3-compatible endpoint with an explicit endpoint, region,
  credentials, and path/virtual-host addressing; or
- the Alibaba Cloud OSS S3-compatible endpoint, using the current documented
  endpoint family and the compatibility measures OSS requires.

This is not a second S3 client and not a reimplementation of S3 operations.
`oss-s3-compat::Client` is `aws_sdk_s3::Client`; all request builders, response
types, errors, streams, and presigning types are the upstream SDK's own types.
The crate only builds a validated upstream `aws_sdk_s3::config::Config` and
returns it, so applications call `client.put_object()`, `client.get_object()`,
and so on directly.

- Crate: `oss-s3-compat` (`0.1.0`; `publish = false`)
- Pinned upstream SDK: `aws-sdk-s3 = "=1.163.0"`
- Rust floor: **1.94.1** (the `rust-version` of `aws-sdk-s3` 1.163.0; the
  `Cargo.lock` included with this crate also resolves every AWS
  runtime/smithy dependency at a 1.94.1 floor)
- License: Apache-2.0 (repository root `LICENSE`)
- Scope: configuration, endpoint validation, and transport/checksum policy.
  Operation behavior remains the upstream SDK's and OSS's.

## Quick start

### Alibaba Cloud OSS

```rust,no_run
use oss_s3_compat::{alibaba, ByteStream, Credentials};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let client = alibaba::client(&alibaba::Options::new(
    "cn-hangzhou", // the actual OSS region, not "oss-cn-hangzhou"
    Credentials::new("access-key-id", "access-key-secret", None, None, "my-app"),
))?;

client
    .put_object()
    .bucket("examplebucket")
    .key("path/object.bin")
    .body(ByteStream::from_static(b"hello"))
    .content_type("application/octet-stream")
    .send()
    .await?;
# Ok(())
# }
```

Use `alibaba::Options::internal(region, credentials)` for
`https://s3.oss-{region}-internal.aliyuncs.com`.

### Generic S3

```rust,no_run
use oss_s3_compat::{AddressingStyle, ByteStream, Credentials, Options};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let client = oss_s3_compat::client(&Options::new(
    "https://s3.example.com",
    "us-east-1",
    Credentials::new("access-key-id", "access-key-secret", None, None, "my-app"),
    AddressingStyle::VirtualHost,
))?;

client
    .put_object()
    .bucket("examplebucket")
    .key("key")
    .body(ByteStream::from_static(b"hello"))
    .send()
    .await?;
# Ok(())
# }
```

Path style is selected explicitly with `AddressingStyle::Path`. A plain `http`
endpoint is rejected by default; set `Options::allow_insecure_http = true` only
for a local/trusted network, knowing that credentials and content are then sent
in plaintext.

For tests or custom transports, call `oss_s3_compat::config()` or
`alibaba::config()` and use the returned upstream `aws_sdk_s3::config::Builder`:

```rust,no_run
# use oss_s3_compat::{alibaba, Credentials};
# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let options = alibaba::Options::new(
    "cn-hangzhou",
    Credentials::new("access-key-id", "access-key-secret", None, None, "my-app"),
);
let config = alibaba::config(&options)?.build();
// let config = alibaba::config(&options)?.http_client(custom_http_client).build();
let client = oss_s3_compat::Client::from_conf(config);
# Ok(())
# }
```

`config()`/`client()` perform validation only and make no network request.

## Configuration policy

Both configurations install these upstream SDK settings:

| Choice | Value | Why |
|---|---|---|
| Credentials | only the `Credentials` supplied by the caller | no environment, profile, IMDS, container, or web-identity lookup |
| Retries | `RetryConfig::disabled()` | one attempt; no implicit retry or endpoint failover |
| Request checksums | `RequestChecksumCalculation::WhenRequired` | suppress optional CRC32/SHA flexible checksums |
| Response checksums | `ResponseChecksumValidation::WhenRequired` | do not opt into validation the service may not provide |
| TLS | rustls via the upstream default HTTPS client | no native-TLS or plaintext default |
| Endpoint | only the explicit endpoint passed by the caller | no discovery, acceleration, dual-stack, FIPS, or ARN endpoint |
| Region | only the explicit signing region passed by the caller | no region discovery |

The returned builder is the upstream builder, so a caller can intentionally
override any of these. This crate does not silently fall back to another
endpoint or credential source.

`Options` and `alibaba::Options` implement `Debug` with credentials redacted;
`Options` also redacts its endpoint so a mistakenly constructed URL containing
user information cannot leak through debug output. Validation errors carry no
endpoint or credential text.

### Endpoint validation

The endpoint must be:

- an absolute `https` URL, or `http` only when `allow_insecure_http` is set;
- a host (a port is allowed);
- free of user information (`user:password@host`), a query, a fragment, and a
  path prefix.

A trailing `/` is normalized away. The Alibaba preset builds and then validates
its endpoint and never allows HTTP.

## Alibaba Cloud OSS S3 preset

The preset follows Alibaba's current public guidance for the S3-compatible OSS
endpoint:

- Endpoint: `https://s3.oss-{region}.aliyuncs.com` (public) or
  `https://s3.oss-{region}-internal.aliyuncs.com` (internal).
- Addressing: **virtual-hosted only and enforced before signing**. The preset
  checks the resolved request host and requires
  `{bucket}.s3.oss-{region}[-internal].aliyuncs.com` with a valid OSS bucket
  name. It does not silently follow the SDK's path-style fallback for IP,
  dotted, or otherwise non-virtual-hostable names. See
  [Addressing and bucket-name contract](#addressing-and-bucket-name-contract).
- Signing region: the actual bucket region, for example `cn-hangzhou`. The
  preset rejects the common mistakes `oss-cn-hangzhou` and
  `cn-hangzhou-internal` rather than interpolating them into the endpoint and
  signing for the wrong region.
- Optional flexible checksums: disabled (`WhenRequired`).
- Payload signing: the upstream SDK default is preserved. A buffered body
  (for example `ByteStream::from_static` or `ByteStream::from(Bytes)`) is
  signed with the SHA-256 of the exact body; an unknown-length streaming body
  falls back to upstream's `UNSIGNED-PAYLOAD` behavior.
- Required checksums: operations that the AWS model marks as requiring a
  checksum (for example `DeleteObjects`) still add one; this preset does not
  rewrite them. See [DeleteObjects and required checksums](#deleteobjects-and-required-checksums).
- Retries: disabled.

### Addressing and bucket-name contract

The AWS SDK treats virtual-hosted addressing as a preference. With
`force_path_style(false)` it can still fall back to path style for an IP
endpoint, a dotted bucket name over HTTPS, or another name that is not
virtual-hostable. OSS's S3-compatible endpoint accepts only a bucket subdomain
on its documented host.

For both sending and presigning, the Alibaba preset checks the input bucket
before identity resolution and rejects invalid names, including access-point
ARNs and S3 Express `--x-s3` and `--xa-s3` names. It also disables S3 Express
session auth: the SDK can otherwise send a `CreateSession` request while
resolving identity, before the signing check runs.

Before signing, the preset also checks the resolved request and requires:

- `https`;
- a host ending in `.s3.oss-{region}.aliyuncs.com` or
  `.s3.oss-{region}-internal.aliyuncs.com`;
- a bucket prefix matching OSS naming rules: 3-63 bytes, lowercase ASCII
  letters, digits, and hyphens, starting and ending with a letter or digit.

Anything else is rejected locally with a fixed error that does not echo the
bucket or credentials. If customizing the upstream builder, leave the preset's
interceptor and session-auth setting in place to retain these guarantees.
The generic [`Options`] config does not enforce these checks: virtual-hosted
addressing remains a preference and the SDK may fall back to path style (for
example for an IP endpoint or a dotted bucket name). Choose
`AddressingStyle::Path` explicitly for services that require path style, and
verify the actual endpoint's addressing rules.

### DeleteObjects and required checksums

`RequestChecksumCalculation::WhenRequired` suppresses only *optional* flexible
checksums. `DeleteObjects` is modeled with a required HTTP checksum, so
`aws-sdk-s3` 1.163.0 emits `x-amz-sdk-checksum-algorithm: CRC32` and an
`x-amz-checksum-crc32` header, and does **not** emit `Content-MD5`. A provider
that only accepts the S3 batch-delete `Content-MD5` form can reject that
request. This crate does not silently rewrite bulk deletes, downgrade the
required checksum, or claim `DeleteObjects` compatibility.

Alibaba's native `DeleteMultipleObjects` API documents `Content-MD5` as a
required request header, so the supported path for bulk deletion on OSS is the
native OSS API/SDK, not this facade. In `aws-sdk-s3` 1.163.0 there is no
`content_md5` member on the `DeleteObjects` builder. `ChecksumAlgorithm::Md5`
is deprecated and is treated as an alias for CRC32 by `aws-smithy-checksums`
0.65.1, so setting it does not produce `Content-MD5`. Raw request
customization exists in the upstream SDK, but this crate does not implement an
MD5 override and does not promise one. Live OSS behavior for the S3-compatible
`DeleteObjects` checksum form is unverified here.

The OSS guide also names `x-oss-content-sha256`. The official AWS SDK examples
for Alibaba (Java, Node.js, Go, C++) rely on the standard `x-amz-content-sha256`
header; where the SDK offers a chunked-encoding switch, the guide disables it.
This preset follows those examples and does not add the OSS-named header. If a
live OSS endpoint turns out to require it, a caller can attach it with a custom
interceptor. This boundary is wire-asserted and is **not** proof that a live OSS
endpoint accepts or rejects either header; no live OSS request is made here.

### Streaming and `aws-chunked` boundary

OSS documents that it does not support `Transfer-Encoding: chunked` and that
AWS SDK uploads can fail with:

```text
InvalidArgument: aws-chunked encoding is not supported with the specified x-amz-content-sha256 value
```

For a **known-length byte body** (`ByteStream::from_static` / `ByteStream::from`
`Bytes`), the tested preset sends:

- `Content-Length` with the exact body size;
- `x-amz-content-sha256` with the SHA-256 of the exact body;
- no `Content-Encoding: aws-chunked`;
- no `Transfer-Encoding`;
- no optional `x-amz-sdk-checksum-algorithm`, `x-amz-checksum-*`, or
  `x-amz-trailer`;
- the original body bytes, not a framing envelope.

The same holds for a known-length `UploadPart` body and for the buffered XML
body of `CompleteMultipartUpload` (the XML is SHA-256 signed). This is the
documented, tested path.

The preset does **not** globally disable HTTP streaming or `Transfer-Encoding`.
Optional checksums are disabled, but for a body whose length is unknown the
upstream SDK can still choose streaming framing and `UNSIGNED-PAYLOAD`. OSS
does not support that framing, and the streaming path is **not verified**
here. Callers must supply a body with an exact known length (the tested path is
`ByteStream::from_static` or `ByteStream::from(Bytes)`; other body types were
not tested) and must not assume that an unknown-length stream works. This crate
does not include a transfer manager, chunked-upload emulation, or
retry/fallback logic.

### Presigned PUT URLs

Presigning is upstream behavior. `aws-sdk-s3` 1.163.0 signs a presigned
`PutObject` with `UNSIGNED-PAYLOAD` and does not bind the URL to a payload hash
or a content length. A presigned PUT URL is therefore a bearer credential: any
holder can upload a body of their choosing until the URL expires. Share it only
over TLS, keep the expiry short, and do not treat it as an integrity-protected
upload. Presigned requests do run the preset's addressing check, so they still
use the required OSS virtual-host form. Live OSS acceptance of a presigned PUT
was not verified here.

## Operation coverage

### Alibaba's published S3 compatibility list

The following table is the operation list published on Alibaba's
[OSS and Amazon S3 compatibility page](https://www.alibabacloud.com/help/en/oss/developer-reference/compatibility-with-amazon-s3)
(accessed 2026-12-05). It is reproduced as an operation index, not as a claim
that this crate implements or verifies each operation.

| Category | Operations listed by Alibaba |
|---|---|
| Bucket | `PutBucket`, `DeleteBucket`, `GetBucket` (`ListObjects`), `GetBucketV2` (`ListObjectsV2`), `GetBucketACL`, `GetBucketLifecycle`, `GetBucketLocation`, `GetBucketLogging`, `HeadBucket`, `PutBucketACL`, `PutBucketLifecycle`, `PutBucketLogging` |
| Object | `DeleteObject`, `DeleteObjects`, `GetObject`, `GetObjectACL`, `HeadObject`, `PostObject`, `PutObject`, `PutObjectCopy`, `PutObjectACL` |
| Multipart | `InitiateMultipartUpload`, `AbortMultipartUpload`, `CompleteMultipartUpload`, `ListParts`, `UploadPart`, `UploadPartCopy` |

`ListBuckets` and `ListMultipartUploads` are **not** in that list. They remain
available in `aws-sdk-s3` 1.163.0 as upstream operations, but this crate makes
no OSS compatibility claim for them and does not wire-test them. `PostObject`
is in Alibaba's list, but `aws-sdk-s3` 1.163.0 has no direct browser-form
`PostObject` operation. This facade provides no browser POST helper and makes
no claim for that flow. S3 Vectors/vector buckets are a separate protocol and
are out of scope.

### Upstream availability and wire-tested status

"Wire-tested" below means the test suite captured the request with the official
Smithy `capture_request` test transport and asserted the URL, signing scope,
headers, and body. It does not mean a live OSS request succeeded.

| Alibaba S3 API | `aws-sdk-s3` 1.163.0 operation | Upstream operation exists | Wire-tested here |
|---|---|---|---|
| `PutBucket` | `create_bucket` | yes | no |
| `DeleteBucket` | `delete_bucket` | yes | no |
| `GetBucket` (`ListObjects`) | `list_objects` | yes | no |
| `GetBucketV2` (`ListObjectsV2`) | `list_objects_v2` | yes | no |
| `GetBucketACL` | `get_bucket_acl` | yes | no |
| `GetBucketLifecycle` | `get_bucket_lifecycle_configuration` | yes | no |
| `GetBucketLocation` | `get_bucket_location` | yes | no |
| `GetBucketLogging` | `get_bucket_logging` | yes | no |
| `HeadBucket` | `head_bucket` | yes | no |
| `PutBucketACL` | `put_bucket_acl` | yes | no |
| `PutBucketLifecycle` | `put_bucket_lifecycle_configuration` | yes | no |
| `PutBucketLogging` | `put_bucket_logging` | yes | no |
| `DeleteObject` | `delete_object` | yes | no |
| `DeleteObjects` | `delete_objects` | yes | yes (required CRC32; see checksum note) |
| `GetObject` | `get_object` | yes | no |
| `GetObjectACL` | `get_object_acl` | yes | no |
| `HeadObject` | `head_object` | yes | request only |
| `PostObject` | none | **no** | no |
| `PutObject` | `put_object` | yes | yes |
| `PutObjectCopy` | `copy_object` | yes | no |
| `PutObjectACL` | `put_object_acl` | yes | no |
| `InitiateMultipartUpload` | `create_multipart_upload` | yes | no |
| `AbortMultipartUpload` | `abort_multipart_upload` | yes | no |
| `CompleteMultipartUpload` | `complete_multipart_upload` | yes | yes |
| `ListParts` | `list_parts` | yes | no |
| `UploadPart` | `upload_part` | yes | yes |
| `UploadPartCopy` | `upload_part_copy` | yes | no |

Not in Alibaba's S3 list, and therefore not claimed or tested by this facade:
`list_buckets`, `list_multipart_uploads`, `list_object_versions`,
`get_bucket_versioning`, `restore_object`, `select_object_content`, and the
bucket configuration families outside the list above. They can still be called
through the raw upstream `Client`; that is an upstream-SDK decision, not an
OSS compatibility claim from this crate.

## Exact wire assertions in this crate

The hermetic tests use synthetic credentials and the official Smithy
`aws_smithy_http_client::test_util::capture_request` transport. No socket, real
credential, or cloud request is used.

They assert:

- Alibaba public endpoint, bucket-as-subdomain URL, and key path;
- Alibaba internal endpoint;
- actual SigV4 credential scope `<access-key>/<date>/<region>/s3/aws4_request`;
- that a buffered `PutObject`, `UploadPart`, `CompleteMultipartUpload`, and
  `DeleteObjects` body carries the SHA-256 of the exact body in
  `x-amz-content-sha256`, present in `SignedHeaders`, with no OSS-named
  `x-oss-content-sha256` header added by the facade;
- that `DeleteObjects` keeps the SDK's required `x-amz-sdk-checksum-algorithm:
  CRC32` and `x-amz-checksum-crc32` headers and sends no `Content-MD5`;
- that a presigned `PutObject` URL uses the virtual-host form and upstream's
  unsigned presigning behavior, with no payload hash in the URL;
- rejection of path-style fallback for a dotted bucket name on both send and
  presign, before any request is transmitted;
- generic virtual-host and path-style URLs, including explicit port, no double
  slash after a trailing endpoint slash, and the SDK's path-style fallback for
  an IP endpoint and a dotted bucket name;
- generic signed payload SHA-256 and absence of the OSS header;
- `Content-Length`, exact body bytes, no `aws-chunked` content encoding, no
  `Transfer-Encoding`, no optional checksum/trailer headers for known-length
  `PutObject` and `UploadPart` bodies;
- retry count one and `WhenRequired` checksum settings;
- rejection of insecure endpoints, user information, query/fragment, path
  prefixes, empty/invalid credentials, invalid regions, and the OSS
  `oss-`/`-internal` region mistakes;
- error and debug output not containing credential material.

The upstream SDK also adds its normal `x-id=<Operation>` query parameter to some
S3 operations (for example `?x-id=PutObject`). The tests accept and sign it;
it is upstream behavior, not a facade feature. Live OSS behavior for that
parameter is not verified here.

## Documented OSS/S3 differences and limits

These are documented constraints, not features this crate papers over:

- **Virtual-host only.** OSS accepts only virtual-hosted-style requests. The
  Alibaba preset enforces the documented bucket-subdomain host before signing
  and rejects the SDK's path-style fallback. The generic path-style mode is for
  other S3-compatible services; using it against OSS will not work.
- **Unsupported Alibaba forms.** The preset supports normal OSS bucket names
  (3-63 lowercase letters, digits, and hyphens) on the documented public or
  internal `s3.oss-*` host. It does not support S3 Express `--x-s3` or `--xa-s3`
  naming, access points, access-point ARNs, dotted names, custom CNAME hosts,
  or another bucket naming form; callers must use a valid OSS bucket name.
  There is no fallback guarantee.
- **Generic addressing is a preference.** For generic [`Options`], the AWS SDK
  may fall back from virtual-hosted to path-style addressing for an IP
  endpoint, a dotted bucket name over HTTPS, or another non-virtual-hostable
  name. The facade does not override that fallback; select
  `AddressingStyle::Path` explicitly when path style is required and verify the
  endpoint's rules.
- **New mainland China accounts need a CNAME.** Alibaba's guide states that,
  starting 2025-03-20, new OSS users must use a custom domain (CNAME) for data
  API operations on buckets in mainland China; default public endpoints are
  restricted for those operations, and HTTPS requires a certificate on the
  custom domain. The Alibaba preset supports the documented public/internal
  `s3.oss-*` endpoints, not an already-bound single-bucket CNAME: the AWS SDK
  prepends the bucket name in virtual-host mode, which does not match a normal
  bucket CNAME. Use the native OSS API/SDK path for CNAME deployments.
- **Region must match the bucket.** An endpoint for one region with a bucket in
  another produces access/signature failures. The preset signs with the region
  you pass and does not discover or retry another region.
- **Clock skew.** OSS rejects S3 SigV4 requests whose timestamp differs by more
  than 15 minutes, as documented by Alibaba. This crate has no clock-skew
  retry.
- **ACL vocabulary.** OSS supports only `private`, `public-read`, and
  `public-read-write` from the S3 ACL modes; `default` is an OSS-native concept
  and is not an S3 ACL value.
- **Storage classes.** OSS and S3 classes are not one-to-one. OSS has five
  classes; Standard/IA/Archive/Cold Archive/Deep Cold Archive do not map
  exactly to AWS's seven, and minimum storage durations and restore times
  differ. Do not assume `GLACIER` means the same thing on both.
- **ETag.** OSS PUT ETags are uppercase where S3's are lowercase; comparison
  must be case-insensitive. Multipart ETag calculation also differs from S3.
- **Restore.** OSS ignores the S3-configured restore duration in S3 API calls;
  restored state defaults to one day and can be extended to seven days. Archive
  access may require a restore first.
- **`x-oss-process`.** Over the S3 protocol OSS limits it to `image/` and
  `style/`; other processing types are not supported.
- **Browser POST.** `PostObject` is in Alibaba's S3 compatibility list, but the
  Rust AWS SDK has no direct PostObject operation and this facade does not add
  one or claim browser form upload support.
- **Presigned URLs are bearer secrets.** A presigned PUT is not content-bound:
  the upstream presigner uses `UNSIGNED-PAYLOAD` and does not include a payload
  hash or length in the URL. Anyone holding the URL can upload until it expires.
  This crate adds no payload binding and makes no live-OSS claim for presigning.
- **No service-side verification.** The tests prove what this crate and the
  upstream SDK put on the wire. They do not prove that a particular OSS region,
  account, bucket policy, or CNAME accepts it.

## Security notes

- Credentials are explicit values only. There is no `aws-config` dependency and
  no environment, profile, IMDS, ECS, or web-identity provider.
- The access key, secret, and STS token are never logged by this crate. `Debug`
  output redacts both the credentials and the generic endpoint.
- Endpoint validation returns fixed errors and never echoes the supplied URL,
  so a URL containing credentials is not reflected in an error.
- The Alibaba addressing guard returns a fixed error and does not echo the
  bucket name or request path.
- A presigned PUT URL is a bearer credential with no payload binding. Treat it
  like a temporary secret.
- The Alibaba preset is HTTPS-only. Generic HTTP is an explicit opt-in.
- Plain HTTP, if enabled, exposes credentials in transit; it is intended only
  for trusted local/test networks.
- Retries are disabled, so a failure does not silently become an extra billed
  request or an implicit failover.
- Tests use synthetic credentials and a fake HTTP transport only.

## Build and test

```sh
cd s3-compat
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

`Cargo.lock` is included for this standalone crate. The root repository
manifests and existing `src`/`tests` are not involved. The package is not a
workspace member of the root `oss-native-sdk` crate and does not change it.

## Official sources

- S3 compatibility and differences:
  <https://www.alibabacloud.com/help/en/oss/developer-reference/compatibility-with-amazon-s3>
- Accessing OSS with an AWS SDK (endpoints, addressing, `aws-chunked` FAQ,
  `x-oss-content-sha256`):
  <https://www.alibabacloud.com/help/en/oss/developer-reference/use-aws-sdks-to-access-oss>
- OSS S3 diagnostics on payload hashing for PUT/POST:
  <https://www.alibabacloud.com/help/en/oss/support/0002-00000427>
- Native OSS `DeleteMultipleObjects` (`Content-MD5` required):
  <https://www.alibabacloud.com/help/en/oss/developer-reference/deletemultipleobjects>
- AWS SDK for Rust S3 crate:
  <https://crates.io/crates/aws-sdk-s3/1.163.0>
- Smithy test transport:
  <https://docs.rs/aws-smithy-http-client/1.5.3/aws_smithy_http_client/test_util/>

All compatibility statements above were checked against the Alibaba pages on
2026-12-05. Official pages change; re-check them before relying on a new
operation, endpoint family, or region.
