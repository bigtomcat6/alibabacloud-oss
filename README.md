# oss-native-sdk

A small async Rust client for a **narrow, typed slice of the native Aliyun OSS
REST API**, using the official OSS V4 request signature
(`OSS4-HMAC-SHA256`).

This is deliberately **not** an S3 client and not a general-purpose OSS SDK.
It exists to serve one application's upload/copy/multipart, browser
read/delete/restore/ACL, and bounded bucket-management workflows, with an
emphasis on unambiguous failure semantics over breadth.

- Crate: `oss-native-sdk` (v0.2.0; 58 typed operations: 28 in the existing
  object/service table (26 Object-family plus `ListBuckets` and
  `GetBucketVersioning`) and 30 bucket/region management operations;
  `publish = false`)
- License: Apache-2.0
- Release notes: [`CHANGELOG.md`](CHANGELOG.md) (native `0.2.0`, S3 facade
  `0.1.0`; not published to a registry)
- Scope contract: [`docs/api-coverage.md`](docs/api-coverage.md)
- Separate S3 surface: [`s3-compat/`](s3-compat/README.md) is an independently
  buildable `oss-s3-compat` crate pinned to `aws-sdk-s3 = 1.163.0`. The root
  crate does not depend on it or reexport it. Its tests wire-assert only the
  exact subset named in its README; no live OSS request or cloud validation is
  claimed.

## What is covered

| Operation | Method / path | Notes |
|---|---|---|
| `PutObject` | `PUT /{key}` | bytes or known-length stream |
| `HeadObject` | `HEAD /{key}` | metadata, optional `versionId`, opt-in exact replay via `send_with_copy_metadata()`, restore state, no body |
| `CopyObject` | `PUT /{key}` + `x-oss-copy-source` | same or cross bucket; opt-in exact metadata replay; typed `x-oss-object-acl` |
| `InitiateMultipartUpload` | `POST /{key}?uploads` | returns upload id |
| `UploadPart` | `PUT /{key}?partNumber&uploadId` | bytes or known-length stream |
| `ListParts` | `GET /{key}?uploadId` | marker pagination |
| `CompleteMultipartUpload` | `POST /{key}?uploadId` | explicit part list |
| `AbortMultipartUpload` | `DELETE /{key}?uploadId` | |
| `GetBucketVersioning` | `GET /?versioning` | read-only status; `PutBucketVersioning` is in the bucket/region table |
| `ListBuckets` | `GET /` | service-level; prefix/marker/max-keys |
| `ListObjectsV2` | `GET /{bucket}?list-type=2` | prefix/delimiter/token/start-after |
| `GetObject` | `GET /{key}` | streamed body; `Range`/`If-Match`; optional `versionId` |
| `GetObjectAcl` | `GET /{key}?acl` | read-only; optional `versionId`; `default` ≠ `private` |
| `DeleteObject` | `DELETE /{key}` | |
| `DeleteMultipleObjects` | `POST /?delete` | 1-1000 keys; exact `Content-MD5` |
| `RestoreObject` | `POST /{key}?restore` | days 1-365; optional tier |
| `ListMultipartUploads` | `GET /?uploads` | both pagination cursors |
| `GetObjectMeta` | `HEAD /{key}?objectMeta` | metadata-only read; never content; supports optional `versionId` query |
| `ListObjects` | `GET /` (bucket-level) | legacy marker pagination: `marker`, `prefix`, `delimiter`, `max-keys`; always requests `encoding-type=url`; returns current object versions only; no delete markers or versions listed |
| `ListObjectVersions` | `GET /?versions` | version listing with both cursors: `key-marker` and `version-id-marker`; returns `Version` and `DeleteMarker` entries interleaved in document order; always requests `encoding-type=url` |
| `UploadPartCopy` | `PUT /{key}?partNumber&uploadId` + `x-oss-copy-source` | server-side part copy; source range/version/ETag; requires the exact `Content-Range` echo for ranged copies |
| `PutObjectAcl` | `PUT /{key}?acl` | typed `x-oss-object-acl`; current version; `ObjectAcl::Unknown` rejected locally |
| `GetObjectTagging` | `GET /{key}?tagging` | typed tag set; exposes the response `x-oss-version-id`; no `versionId` request |
| `PutObjectTagging` | `PUT /{key}?tagging` | typed tag set; at most 10 tags, local alphabet/length/duplicate-key validation |
| `DeleteObjectTagging` | `DELETE /{key}?tagging` | removes all object tags; no `versionId` request |
| `GetSymlink` | `GET /{key}?symlink` | typed target/ETag/last-modified/metadata; the target is percent-decoded |
| `PutSymlink` | `PUT /{key}?symlink` | typed target, ACL, storage class, metadata; forbids overwrite by default; `Enabled`/`Suspended` versioning makes that header ineffective |
| `CleanRestoredObject` | `POST /{key}?cleanRestoredObject` | ends a restored copy; never deletes the object or version |

### Bucket and region operations

The 30 bucket/region operations are closed, typed methods. Every `Put*` call
replaces the whole configuration; every `Get*` read and `DescribeRegions` is
read-only. `PutBucket` can modify metadata when repeated, and `DeleteBucket`
never empties a bucket.

| Family | Operations | Notes |
|---|---|---|
| Region discovery | `DescribeRegions` | optional `regions` filter; typed region endpoints are reported, never routed to |
| Bucket basics | `PutBucket`, `DeleteBucket`, `GetBucketInfo`, `GetBucketLocation`, `GetBucketStat` | create/delete/info/location/stat; `PutBucket` accepts storage class, redundancy, ACL, resource group; `DeleteBucket` requires an empty bucket; `GetBucketInfo`/`GetBucketStat` expose a typed subset of documented fields |
| Bucket ACL | `GetBucketAcl`, `PutBucketAcl` | typed grant; `Unknown` is retained on read and rejected on write |
| Bucket versioning | `PutBucketVersioning` | `Enabled`/`Suspended` request values only |
| Lifecycle | `GetBucketLifecycle`, `PutBucketLifecycle`, `DeleteBucketLifecycle` | full replacement; typed common rule fields; 1..=1000 rules; unmodeled read elements fail closed; same-action overlap is an explicit opt-in |
| CORS | `GetBucketCors`, `PutBucketCors`, `DeleteBucketCors` | full replacement; 1..=20 rules; wildcard and header validation |
| Logging | `GetBucketLogging`, `PutBucketLogging`, `DeleteBucketLogging` | typed target bucket, prefix, and optional role; never writes logs itself |
| Default encryption | `GetBucketEncryption`, `PutBucketEncryption`, `DeleteBucketEncryption` | one typed rule; AES256/KMS/SM4 with KMS key/data-encryption relationships validated |
| Bucket tags | `GetBucketTags`, `PutBucketTags`, `DeleteBucketTags` | full replacement; 1..=20 tags; 64-byte keys, 128-byte values, unique keys |
| Bucket policy | `GetBucketPolicy`, `PutBucketPolicy`, `DeleteBucketPolicy` | **raw validated JSON, not a typed policy model**: 16 KiB total and 4095-byte field limits |
| Block Public Access | `GetBucketPublicAccessBlock`, `PutBucketPublicAccessBlock`, `DeleteBucketPublicAccessBlock` | models the single `BlockPublicAccess` boolean; no `Default`, so the setting is always explicit; disabling/deleting can let existing public grants take effect |

The bucket ACL, versioning, lifecycle, CORS, logging, encryption, tags, and
Block Public Access payloads use typed models. The bucket policy is the
deliberate exception: `GetBucketPolicy` returns the exact UTF-8 JSON document
and `PutBucketPolicy` accepts a JSON string validated locally (object root,
string `Version`, `Statement` array with `Allow`/`Deny`, 16 KiB total, 4095-byte
fields); it is not parsed into a typed policy AST. Lifecycle models the common
documented fields but is not a full model: `GetBucketLifecycle` fails closed on
unmodeled rule elements (including the legacy absolute `Date`) instead of
silently dropping them, because `PutBucketLifecycle` replaces the whole
configuration and a lossy read-then-PUT could delete actions. A read-only
`AtimeBase` annotation is the sole intentional exception. The overlap header
`x-oss-allow-same-action-overlap` is opt-in via
`put_bucket_lifecycle_allow_same_action_overlap`; the default call omits it. It
validates 1..=1000 rules, <=100 `Not` filters, 1023-byte prefixes,
256-character rule IDs, tag limits, and date/size constraints before sending.
`GetBucketInfo` and `GetBucketStat` expose typed subsets rather than every
documented element. `DescribeRegions` records endpoints but never routes to them.

`PublicAccessBlockConfiguration` has no `Default`: blocking public access is an
explicit decision, and `new(false)` (or deleting the bucket-level block) can let
existing bucket ACL, bucket policy, or object ACL grants take effect again,
especially when no account-level block is enabled. Review those grants first.

Every typed operation has an exhaustive `Operation` variant. The 30 new
bucket/region variants were added to `Operation`, its `as_str` match, and its
`may_mutate` match (18 mutating, 12 read-only).

Any operation not in these tables is out of scope. See `docs/api-coverage.md`
for the operation-level contract and the explicitly non-promised surface.

## Quick start

```rust,no_run
use bytes::Bytes;
use oss_native_sdk::{Client, Credentials};

# async fn run() -> Result<(), oss_native_sdk::Error> {
let client = Client::builder()
    .endpoint("oss-cn-hangzhou.aliyuncs.com")
    .region("cn-hangzhou")
    .credentials(Credentials::new("access-key-id", "access-key-secret"))
    .build()?; // validates locally; no request

let put = client
    .put_object("examplebucket", "path/object.bin", Bytes::from_static(b"hello"))
    .content_type("application/octet-stream")
    .send()
    .await?;
println!("etag = {:?}", put.etag);
# Ok(())
# }
```

`build()` performs no I/O, so a misconfigured client fails before anything is
billed.

## Deliberate design decisions and tradeoffs

### OSS-native, not S3-shaped

Endpoints are OSS virtual-host endpoints (`bucket.oss-cn-hangzhou.aliyuncs.com`),
not S3 paths. Canonicalization follows the OSS V4 documentation and the official
Go SDK vectors, not AWS SigV4. In particular:

- The canonical URI is `/{bucket}/{key}` even though the transmitted
  virtual-host path is `/{key}`. The bucket prefix is part of the signature.
- Query parameters are percent-encoded with **uppercase** hex and sorted by
  encoded name; an absent/empty value is emitted as a bare name (`?uploads`,
  `?versioning`) with no `=`.
- `+` is never an encoding for space anywhere in a key, a query, or
  `x-oss-copy-source`. Space is `%20`; a literal `+` is `%2B`.
- Body length is signed as an *additional* header (`content-length`) rather than
  a default-signed header.

The signer is verified against the official published Go SDK vectors
(`oss/signer/signer_test.go`: basic, STS token, and additional-headers cases).
The canonical request and its SHA-256 from the official V4 documentation page
are reproduced exactly; the page's printed final signature is illustrative (it
does not verify against that canonical request and the placeholder secret), so
signature correctness is anchored on the Go SDK vectors.

### Raw keys are accepted, with documented unsafe gaps rejected

Keys may contain spaces, `+`, `%`, non-ASCII UTF-8, and `/`; slashes stay
slashes. Before any socket work, the SDK rejects:

- empty keys, or keys over 1023 bytes;
- keys starting with `/`;
- ASCII control characters (which are invalid in HTTP headers and XML);
- keys containing a `.` or `..` path segment (path-traversal ambiguity);
- invalid bucket names and invalid part/upload-id values.

The local request URL uses an explicit path-style form for loopback endpoints
and virtual-host form for real endpoints; both sign the same authoritative
`/{bucket}/{key}` canonical URI. This is tested.

### No redirects, no retries, no implicit preflights

- `reqwest` is configured with `redirect::Policy::none()`. A 3xx becomes a
  structured service error and is surfaced, never followed.
- The SDK performs **no** application-level retries, and it explicitly installs
  `reqwest::retry::never()` so reqwest's default protocol-NACK retrying is
  disabled. A request is attempted at most once.
- Nothing is fetched implicitly. In particular, the SDK never calls
  `GetBucketVersioning` on your behalf to decide whether
  `x-oss-forbid-overwrite` will be honored. That is one billable request per
  check and the caller owns it.
- Loopback endpoints are built with `no_proxy()`, so local test traffic cannot
  leak through an environment proxy.

### Unknown outcomes are first-class

`Error` has three shapes:

| Variant | Meaning | Safe next step |
|---|---|---|
| `InvalidInput` | rejected locally | fix input; nothing was sent |
| `Service(ServiceError)` | the service answered with a rejection | branch on code/status |
| `OutcomeUnknown(OutcomeUnknown)` | request may have been sent; outcome not established | reconcile, then decide |

`OutcomeUnknown` carries `operation`, `phase` (`Transport`, `Body`, `Decode`),
any status/request id that did arrive, and `may_have_applied`. For mutating
operations it is set conservatively: a connection that failed after the request
started, a body read that ended early, or a success body that could not be
decoded all leave `may_have_applied = true`. Reconcile with `HeadObject`
(writes/copies) or `ListParts`/`HeadObject` (multipart) instead of retrying
blindly.

A `HeadObject` reconciliation verifies the **current** state of the key under
your own evidence (size, ETag, CRC64, metadata). It does not prove that a
particular earlier `CopyObject` or `PutObject` produced that state: another
writer can have changed the object, or the observed version may predate or
postdate the ambiguous request. Treat HEAD as evidence, not as proof of which
mutation applied.

`HeadObject::send_with_copy_metadata()` performs the same single HEAD request
as `send()` and returns `(HeadObjectResponse, Option<CopyObjectMetadata>)`. The
`HeadObjectResponse` keeps its original public shape; the optional second value
is an exact snapshot of the writable metadata seen by that HEAD: raw
`Content-Type`, `Content-Language`, `Content-Encoding`, `Content-Disposition`,
`Cache-Control`, `Expires` and `x-oss-meta-*` values. It returns `None` instead
of a lossy or partial map when the observation cannot be replayed exactly:
duplicate headers, non-UTF-8 or otherwise unsendable values, an empty metadata
name, `x-oss-persistent-headers`, **any response header outside the strict
protocol/service allowlist**, or an ambiguous/unsupported server-side
encryption observation. The supported, exact encryption observations are
plaintext (all encryption headers absent), `AES256` without a key id, and
`KMS` with one exact non-empty key id. An orphan
`x-oss-server-side-encryption-key-id`, `AES256` with a key id, `KMS` without a
key id, duplicate/empty/non-UTF-8 encryption headers, another algorithm, any
`x-oss-server-side-data-encryption`, or a raw/parsed encryption mismatch makes the
snapshot `None`. A mismatch includes trimming-only matches, control-character
filtering, and parser-cap truncation: the raw algorithm must equal the wire
algorithm the ordinary parser and COPY request use, and the raw KMS key id must
equal the parsed id and be sendable unchanged; ordinary `send()` is unchanged. Custom persistent metadata can be returned
individually rather than only in the bundle (the official Ali OSS example at
<https://developer.aliyun.com/article/499171> emits `myheader1: myvalue1`), so an
unknown header fails closed and is never echoed. No HEAD observation field is
copied automatically. The snapshot derives `PartialEq`/`Eq`, so a before/after
HEAD comparison can use it directly.

A related OSS hazard is handled explicitly: OSS can return **HTTP 200 with an
`<Error>` body** (documented for `CompleteMultipartUpload`, seen elsewhere). The
SDK parses every success body for an error document first, and reports it as a
`ServiceError` with `http_status = 200` and `may_have_applied = true` for
mutations.

`ServiceError` retains `http_status`, `Code`, `Message`, `RequestId`, `HostId`,
`EC`, `RecommendDoc`, and `x-oss-server-time` when present. A `HEAD` rejection
has no HTTP body by definition, so the error is reconstructed from documented
headers (`x-oss-request-id`, `x-oss-ec`, `x-oss-host-id`) and, when present, the
base64 `<Error>` document in `x-oss-err`, plus the HTTP reason phrase. Unknown
codes are preserved verbatim rather than mapped or dropped.

Diagnostic bodies are bounded (64 KiB for error documents, 4 MiB for success
documents). A truncated error body is still classified with a tolerant element
scan, so a huge message does not turn a definite rejection into an unknown
outcome. A success body above the bound is never silently truncated, because a
partial success document cannot be trusted: for a read it is rejected as
`InvalidInput` (nothing was mutated), while for a mutation it becomes
`OutcomeUnknown` with the success status and diagnostics, because the write may
already have been applied. The SDK never replays the request.

### Credential redaction

The `Debug` implementation for `Credentials` redacts all credential values. The
SDK does not log or include signing internals in errors. The STS token is sent
as the signed `x-oss-security-token` header. Client construction rejects tokens
with leading or trailing whitespace.

Before retaining service errors or response diagnostics, the SDK replaces
matches for the request's AccessKey secret, standalone AccessKey ID, STS token,
signed `Authorization` value, and signature with `<redacted>`. This also covers
error documents decoded from `x-oss-err`, and applies before `Debug` or `Display`
can render those fields.

### Safe-by-default overwrite protection, with an explicit opt-out

`PutObject`, `CompleteMultipartUpload`, and `PutSymlink` send the signed
`x-oss-forbid-overwrite: true` header by default, so a key collision fails with
`409 FileAlreadyExists` instead of silently clobbering data. Call
`.allow_overwrite()` to opt into normal OSS overwrite semantics where offered.

Important, documented OSS limitation exposed rather than hidden:

- `x-oss-forbid-overwrite` is honored **only** on a bucket that has **never**
  enabled versioning. If versioning is `Enabled` or `Suspended`, OSS ignores the
  header and the write (including a symlink) may overwrite.
- The header has a documented QPS cost; OSS asks high-throughput users
  (QPS > 1000) to contact support.
- The caller must preflight `GetBucketVersioning`, confirm the bucket has never
  enabled versioning, and ensure that configuration is stable for the lifetime
  of the workflow. The SDK provides `GetBucketVersioning`, including the
  documented empty-`VersioningConfiguration` "never enabled" case. A response
  that does not match the documented shape (an unexpected child element, more
  than one `Status`, or a non-empty value this version does not recognize) is
  reported as `VersioningStatus::Unknown`, never as "never enabled", because a
  wrong "safe" answer would defeat the protection. The SDK does not enforce the
  decision.

### Copy is not a destination CAS

`CompleteMultipartUpload` requires a non-empty, strictly ascending, duplicate-free
part list (ETags as returned by `UploadPart`); the SDK validates this before
sending.

`CopyObject` can require a source ETag (`x-oss-copy-source-if-match`) and can
set destination metadata, storage class, and object ACL explicitly. That
condition protects the **source** only. It is not compare-and-swap on the
destination; a concurrent writer can still win. Metadata is only sent when you
set it, because a same-key copy ignores source metadata and takes request
metadata - use `metadata(...)` or `replace_metadata(...)` to be explicit.

`preserve_metadata(...)` is the opt-in exact path: it sends
`x-oss-metadata-directive: REPLACE` plus the raw standard writable headers and
`x-oss-meta-*` values from a `HeadObject::send_with_copy_metadata()` snapshot.
It adds no other HEAD field. Replay-only input validation rejects an empty or
case-duplicate user-metadata name before the request, without changing the
legacy `metadata(...)`/`replace_metadata(...)` path. `object_acl(ObjectAcl)`
sends the typed `x-oss-object-acl` value; `ObjectAcl::Unknown` is rejected
locally before any request, never sent as a weaker fallback.

Official CopyObject reference facts this contract follows:

- A same-key copy on a bucket that has never enabled versioning ignores source
  metadata **regardless of `x-oss-metadata-directive`** and uses the metadata
  in the request; REPLACE plus the observed values is therefore explicit, not
  a claim that OSS would copy them otherwise.
- `x-oss-tagging-directive` defaults to `Copy`, so tags are copied
  independently of the metadata directive; this SDK models no tag option.
- `x-oss-server-side-encryption` is never inherited: omitting it leaves the
  destination object unencrypted, regardless of the source. Set it explicitly
  with the existing `ServerSideEncryption` option; a KMS key id is required
  when the source uses KMS.
- `x-oss-object-acl` documents `default`, `private`, `public-read`, and
  `public-read-write`; a same-key copy resets the object to the bucket default
  unless the caller sets it.

Evidence caveat: the loopback tests prove only what the SDK sends and signs.
`Content-Language` is in the official standard-metadata list, but the REST
`CopyObject`/`HeadObject` request/response tables do not list it separately, so
its acceptance by CopyObject is not independently verified here.

Evidence:
<https://help.aliyun.com/zh/oss/developer-reference/copyobject>,
<https://www.alibabacloud.com/help/en/oss/developer-reference/headobject>,
<https://www.alibabacloud.com/help/en/oss/user-guide/manage-object-metadata-10>,
the official Go SDK V2 `CopyObjectRequest` metadata fields
(`Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Type`,
`Expires`, `x-oss-meta-*`, `x-oss-metadata-directive`, `x-oss-object-acl`), and
the official standard-metadata list that also includes `Content-Language`, and
the custom-header example at <https://developer.aliyun.com/article/499171>.

### Browser operations: listings, streamed reads, deletes, restore

`ListBuckets` and `ListObjectsV2` expose the documented pagination cursors
(`marker`/`next_marker`, `continuation_token`/`next_continuation_token`);
`ListObjectsV2` and `ListMultipartUploads` always request `encoding-type=url`
where the API supports it (`ListBuckets` does not define that parameter). Keys
and cursors are read as exact XML text and only then percent-decoded: a trailing
space in `<Key>draft </Key>` stays part of the key, so it cannot be mistaken for
the requested `draft`. Numeric, boolean, date, and enum scalars are trimmed.
Decoding is strict percent decoding: `%20` is a space, a literal `+` remains `+`,
and malformed escapes are reported as `OutcomeUnknown` (`Decode`) instead of
producing a partially decoded key. A decoded multipart `NextKeyMarker` is an
opaque query cursor, not a request path: `part%0Aname` decodes to a value that is
percent-encoded again for the next page. `Contents.RestoreInfo` is parsed into
the same `RestoreInfo` model used by `HeadObject`'s `x-oss-restore`.

`GetObject` never buffers or XML-parses a success body: bytes are streamed as
they arrive, with response headers (`ETag`, CRC64, content length, `Content-Range`,
storage class) exposed before the body. `Range` and `If-Match` are sent and
signed as additional headers. The stream checks the received byte count against
the declared `Content-Length`; a truncated or overlong body produces one
`OutcomeUnknown` with phase `Body` and `may_have_applied = false`. CRC64 is
exposed but not recomputed by the SDK. Non-2xx responses are read and classified
before any stream is returned, so `403 InvalidObjectState` is a normal service
error, not a broken stream.

`GetObjectAcl` is a read-only `GET /{key}?acl` of the current version by
default; `GetObjectAcl::version_id()` adds the optional `versionId` query for a
historical version. OSS documents HTTP 200 for it, so any other 2xx response
is a decode error carrying the actual status. The four documented `Grant`
values stay distinct, so `default` (the object inherits the bucket ACL) is
never presented as `private`. An unrecognized `Grant` becomes
`ObjectAcl::Unknown` with the exact trimmed text in `raw_acl`; it is never
coerced to `default`. A missing or duplicate `AccessControlList`/`Grant`, an
empty or nested `Grant`, a wrong root, stray non-whitespace text inside the
document, non-whitespace text or CDATA outside the root, or unparseable XML is
an `OutcomeUnknown` decode error instead of a usable ACL.

`DeleteObject` is a single `DELETE`. `DeleteMultipleObjects` sends at most 1000
keys and computes the exact-body `Content-MD5` locally. Its response never
infers success for a key OSS did not confirm: verbose mode lists only explicitly
deleted keys and OSS omits failures from its documented body, so a missing key is
not a success; quiet mode returns an empty body and confirms only that the batch
was accepted. Any per-key error element a compatible service supplies is
exposed as key/code/message. The key is retained exactly for reconciliation;
service-controlled code and message are scrubbed with the same credential
redactor as the rest of the request diagnostics.

`RestoreObject` validates `days` in 1-365 and leaves the class-specific limits
(Archive 1-7, Cold/Deep Cold Archive 1-365) to the caller. An optional typed tier
is sent as `JobParameters.Tier`. The result is explicit: `Started` (202),
`AlreadyRestored` (200), or `InProgress` (documented 409
`RestoreAlreadyInProgress`); the request id remains in diagnostics. `HeadObject`
keeps the raw `x-oss-restore` string and adds a parsed `restore_info`.
`Restored` requires `ongoing-request="false"` **and** a well-formed
`expiry-date` HTTP date; a missing, empty, or unparseable expiry stays `Unknown`
with the raw value retained.

### Error classification and wrong-region endpoints

`ServiceError` keeps `RequestId` and `EC` and now classifies the failures this
workflow must branch on: auth/permission (`AccessDenied`, `SignatureDoesNotMatch`,
invalid AccessKey/STS), wrong region/endpoint, object not restored
(`InvalidObjectState`), already exists (`FileAlreadyExists`), not found,
redirects, and service timeouts
(408/504). A bare 403 is not guessed as auth because it can also be an
object-state failure. `Error::is_not_found` and `Error::is_timeout` are
conveniences; a transport timeout remains `OutcomeUnknown` with phase
`Transport`.

An OSS wrong-region error can carry an `Endpoint` element. The SDK parses it
only as a bare hostname (rejecting schemes, userinfo, ports, paths, queries,
fragments, percent escapes, and other URL syntax), lowercases it, and exposes it
as `ServiceError::endpoint`. Redaction runs after that normalization, so a
reflected credential (including an STS token or one that differs only by case)
drops the hint instead of appearing in diagnostics. It never follows a redirect
or routes a request to that endpoint; the caller must rebuild the client
explicitly after trusting it.

### Typed, minimal models

Responses expose the fields this workflow needs: ETags with their quotes
preserved, storage class (including `ColdArchive` and `DeepColdArchive`),
optional decimal `u64` CRC64, content length, version ids, encryption, and
request diagnostics. Obscure options and headers are intentionally not modeled;
adding them later is additive. Bucket/region configuration is typed except the
bucket policy, which stays an opaque, locally validated JSON document because
its statements are service-defined. Lifecycle models common documented fields
but is not a full lifecycle model: unmodeled GET rule elements (including the
legacy absolute `Date`) fail closed rather than being dropped, because a later
replacement PUT would delete them; same-action overlap is explicit opt-in.
`GetBucketInfo` and `GetBucketStat` return typed subsets, not every documented
field.

### Transport

One shared `reqwest` client per `Client`, rustls only, with configurable connect
and per-read timeouts and an optional overall timeout (unset by default so large
uploads are not cut off mid-stream). Uploads require a known length; streaming
bodies declare it and the SDK signs and sends `Content-Length`.

### Clock

The signer takes an explicit timestamp. Production uses the system clock;
tests pass fixed instants, so no test depends on wall-clock time and there is no
clock-skew machinery in the SDK.

## Testing

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
```

Tests are hermetic:

- signer vectors are the published official vectors and the official docs
  canonicalization example;
- integration tests run against a loopback HTTP server over a real socket and
  assert the actual request line, headers, signature, and body bytes;
- coverage includes V4 canonicalization/ordering, uppercase percent-encoding,
  dot-segment rejection, `200`-with-`<Error>`, `409 FileAlreadyExists`, unknown
  codes, HEAD-without-body fallback, no redirect following, no retry after a
  mid-flight disconnect, ambiguous statuses for mutations, multipart resume via
  `ListParts`, and `GetBucketVersioning` blank/`Enabled`/`Suspended`/unknown;
- Task 1 browser coverage adds exact signed method/path/query/header checks for
  `ListBuckets` (service-level `/`), `ListObjectsV2`, `GetObject`, `DeleteObject`,
  `DeleteMultipleObjects`, `RestoreObject`, and `ListMultipartUploads`; Chinese
  space-plus-percent key/prefix round trips; URL-encoded plus preservation;
  empty/truncated pages; streamed full/range/truncated bodies; exact delete body
  and `Content-MD5`; quiet/verbose/omitted-key delete semantics; restore
  202/200/409 outcomes; parsed `RestoreInfo`; and the required error documents.
- `GetObjectAcl` adds an exact signed `?acl` request, all four documented ACL
  values as distinct variants, unknown `Grant` retention, non-200 2xx decode
  errors that keep the received status, malformed-document and outer text/CDATA
  decode errors, and `RequestId`/`EC` retention on `AccessDenied`.
- Copy metadata replay adds a HEAD-to-COPY round trip for all six writable
  standard headers plus `x-oss-meta-*`, an independent signature check that
  binds the standard additional headers and `x-oss-object-acl`, `None` for
  `x-oss-persistent-headers` and for a single custom response header with no
  bundle, an unchanged plain-copy default, replay-scoped empty/case-duplicate
  name rejection, and local rejection of `ObjectAcl::Unknown` before any
  request. Signed HEAD checks cover supported plaintext, `AES256` without a key
  id, and exact-key-id `KMS`; the snapshot is `None` for an orphan key id,
  `AES256` with a key id, `KMS` without a key id, duplicate/empty/non-UTF-8
  encryption headers, another algorithm, any data-encryption header, and any
  raw/parsed mismatch (trimming-only matches, internal-control filtering, or
  parser-cap truncation). Ordinary `send()` remains unchanged.
- v0.2 read/traversal batch adds exact signed wire checks for `GetObjectMeta`
  (including optional `versionId`), `ListObjects` V1 legacy pagination, and
  `ListObjectVersions` with both cursors and explicit delete-marker
  differentiation; empty/final pages, malformed entries, invalid filters
  rejected before sending, and representative read failures.
- The object-subresource batch adds exact signed checks for `UploadPartCopy`
  (including ranged `Content-Range` echo), `PutObjectAcl`, object tagging,
  symlinks, `CleanRestoredObject`, and `versionId` on Get/Head/ACL reads.
- The bucket/region batch adds 22 loopback tests (`tests/bucket.rs`) asserting
  each signed method/path/subresource/body and the typed get/put/delete round
  trips for ACL, versioning, lifecycle, CORS, logging, encryption, tags, policy,
  and Block Public Access; invalid buckets are rejected before network I/O.
  Lifecycle tests cover exact `Not` prefix bytes, fail-closed decode on
  unmodeled/legacy `Date` elements, and explicit same-action-overlap opt-in.
  The exhaustive `Operation` enum is updated alongside every new operation.

The separate `s3-compat/` crate has its own hermetic tests; this crate does not
run or count them. No real credentials, no real OSS endpoint, and no billable
request are used.

## Out of scope

Application policy - queues, SQLite, billing thresholds, lifecycle automation -
does not belong in this crate. Remaining gaps include `AppendObject`,
`SealAppendObject`, `SelectObject`, `CreateSelectObjectMeta`, `OptionObject`,
`GetBucketPolicyStatus`, and bucket configuration families outside the table
above (website, referer, replication/RTC, inventory, resource groups, WORM,
access points, HTTPS/TLS, storage quota, overwrite config, request payment,
access monitor, archive direct read, CNAME, image styles, metadata table
configuration). S3 Control, S3 form POST, and full S3 compatibility are also out
of scope; see `docs/api-coverage.md`. Version addressing is supported on
`HeadObject`, `GetObject`, `GetObjectAcl`, and `GetObjectMeta`; only
`UploadPartCopy` can select an explicit historical source version.
`CopyObject` always copies the current source and only reports the copied
version (`x-oss-copy-source-version-id`); other operations still use the
current version.
