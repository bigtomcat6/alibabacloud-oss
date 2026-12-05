# OSS Rust SDK API Coverage

**Repository:** `oss-native-sdk` (standalone crate)  
**Status:** current scope contract for native crate `oss-native-sdk` 0.2.0;
the original v0.1.0 slice was extended 2026-12-03 with the Task 1 browser
operations (list/download/delete/restore), 2026-12-04 with read-only
`GetObjectACL` plus exact `CopyObject` metadata replay and a typed object-ACL
option, and 2026-12-05 with `GetObjectMeta`, `ListObjects` (legacy V1),
`ListObjectVersions`, the object-subresource batch (`UploadPartCopy`,
`PutObjectAcl`, object tags, symlinks, `CleanRestoredObject`), and the
bucket/region management batch (30 operations). Documentation reviewed
2026-12-05. The separate `s3-compat/` crate remains independently versioned at
`0.1.0`; phase labels like "v0.2" below are roadmap names, not crate versions.
**Target API:** Alibaba Cloud OSS REST API (China site); async Rust; native V4 signing (`OSS4-HMAC-SHA256`)  
**Boundary:** This document records official documentation and scope decisions only. It used no cloud credentials, made no OSS request, and incurred no charges. It does not modify the ObjPort application, other repositories, or `.git`.  
**Framing:** This table defines what is promised, not proof that the full API is implemented. The current slice serves ObjPort's browser/document and bounded bucket-management workflows; everything else is a backlog for later sessions, not a schedule.

> Note: this review confirmed that Alibaba Cloud publishes an official Rust V2 preview repository, [alibabacloud-oss-rust-sdk-v2](https://github.com/aliyun/alibabacloud-oss-rust-sdk-v2), with the crates.io package `alibabacloud-oss-sdk-rust-v2-api-model` (`0.1.0-delta.1`). It is not a dependency of this slice; this document does not define its API or expand on it further. It is a reference for the official direction only.

## 1. Scope rules

### 1.1 What counts as current coverage

An operation is covered only if all of the following hold:

1. It is explicitly listed in the operation table below.
2. It has a public async API, and its request and response use this SDK's own typed models.
3. Its request uses native V4 signing.
4. The "Explicit boundary" column and the fields declared by the model documentation form the promised scope.
5. Its official operation page link is traceable.

Consequently:

- An unlisted operation is not covered, even if its REST path is similar or it belongs to the same official category.
- Coverage is **operation-level, not field-level**. Modeling one field does not mean other optional request headers, response headers, or XML elements are modeled.
- The current slice includes 30 typed bucket/region operations (section 2.2). This is a bounded control-plane subset, not the full control plane.
- This table does not issue conclusions such as "full OSS", "all APIs", or "all optional fields".

### 1.2 Explicitly not promised

- No promise of all REST operations, all request headers, response headers, XML elements, or error codes.
- No full control plane. The current slice covers bucket/region basics, ACL, versioning writes, lifecycle, CORS, logging, default encryption, bucket tags, bucket policy, Block Public Access, and `DescribeRegions`. It does not cover website, referer, replication/RTC, inventory, resource groups, WORM, access points, HTTPS/TLS, storage quota, overwrite config, request payment, access monitor, archive direct read, CNAME, image styles, metadata table configuration, `OptionObject`, or `GetBucketPolicyStatus`.
- Object ACL writes, symlinks, and object tags are current-version only; `GetObjectAcl` accepts optional `versionId`. No operations beyond those listed in section 2. Version addressing exists on `HeadObject`, `GetObject`, `GetObjectAcl`, and `GetObjectMeta`; only `UploadPartCopy` can select an explicit historical source version (`CopyObject` only reports the source version it copied, via `x-oss-copy-source-version-id`); `DeleteObject`, `DeleteMultipleObjects`, object tagging, and symlink do not accept `versionId`.
- No automatic paginator, retry, concurrency, resumable transfer, automatic partitioning, or checksum policy. Listing operations expose their documented cursors; this table does not add an aggregate paginator.
- No specialized APIs: Vectors, Tables, AI VibeFlow, Resource pool QoS, LiveChannel, or OSS Agent.
- No OSS-HDFS. It is a separate access service, not an operation family of this REST SDK.
- No S3 compatibility semantics in this crate. The separate `s3-compat/` crate is an explicit configuration facade over `aws-sdk-s3 = 1.163.0`; it is not part of this native V4 client and is wire-tested only for its named subset, including the pre-signing guard and required-CRC32/no-`Content-MD5` `DeleteObjects` caveat, with no cloud validation or live claim.
- No claim of real-cloud verification. Live verification with credentials and costs is a separate decision for the user's own environment.

## 2. Current promised operations

The current scope has 58 typed operations: 28 in the existing object/service table (26 Object-family plus `ListBuckets` and `GetBucketVersioning`) and 30 bucket/region management operations in section 2.2. "Typed surface" means the operation provides typed request/response models for this slice, not raw XML passthrough (the bucket policy is the deliberate opaque-JSON exception). The first nine are the original v0.1.0 slice; seven were added on 2026-12-03 for ObjPort's browser operations; `GetObjectACL` was added read-only on 2026-12-04; `GetObjectMeta`, `ListObjects` (legacy V1), and `ListObjectVersions` were added on 2026-12-05 for read/traversal compatibility; and the 2026-12-05 object-subresource and bucket/region batches added the remaining rows.

### 2.1 Object and service operations

| Operation | REST request | Official category | Typed surface | Covered | Explicit boundary |
|---|---|---|---|---|---|
| [PutObject](https://help.aliyun.com/zh/oss/developer-reference/putobject) | `PUT /ObjectName` | Object / basic operations | request + response headers | Yes | Single PUT; the official per-request limit is 5 GB; larger objects require multipart. Models only fields used by this slice; does not promise all optional headers. |
| [HeadObject](https://help.aliyun.com/zh/oss/developer-reference/headobject) | `HEAD /ObjectName` | Object / basic operations | request + response headers | Yes | Metadata only, no body; models core response headers including raw and parsed `x-oss-restore`. `HeadObject::send_with_copy_metadata()` performs the same single HEAD request and returns the ordinary `HeadObjectResponse` (exact existing public shape) plus an optional exact snapshot of the writable standard headers (`Content-Type`, `Content-Language`, `Content-Encoding`, `Content-Disposition`, `Cache-Control`, `Expires`) and `x-oss-meta-*` values. The snapshot is `None` when not exactly replayable, including any response header outside the strict protocol/service allowlist or an ambiguous/unsupported server-side encryption observation (only plaintext, `AES256` without a key id, and `KMS` with one exact key id are supported). The gate also compares the raw header bytes with the ordinary parsed value and the COPY request value; a trimming-only match, control filtering, or parser-cap truncation makes the snapshot `None` instead of letting the copy use a different algorithm or key. Ordinary `send()` retains its existing shape. Supports the documented optional `versionId` query. Does not promise all `x-oss-*` fields, all version-related fields, or automatic preservation. |
| [CopyObject](https://help.aliyun.com/zh/oss/developer-reference/copyobject) | `PUT /DestObjectName` with `x-oss-copy-source` | Object / basic operations | request + response headers | Yes | Single object copy; `UploadPartCopy` is a separate multipart operation. Opt-in `preserve_metadata` sends `x-oss-metadata-directive: REPLACE` plus only the exact standard writable headers and `x-oss-meta-*` values from a `HeadObject::send_with_copy_metadata()` snapshot. A typed `object_acl` sends `default`, `private`, `public-read`, or `public-read-write`; `Unknown` is rejected locally before any request. Tags keep the documented default `Copy`; encryption is never inherited and stays explicit; a same-key never-versioned copy ignores source metadata regardless of the directive. Does not promise all condition or tag options. |
| [InitiateMultipartUpload](https://help.aliyun.com/zh/oss/developer-reference/initiatemultipartupload) | `POST /ObjectName?uploads` | Object / multipart upload | request + response XML | Yes | Returns uploadId; does not promise all initialization options. |
| [UploadPart](https://help.aliyun.com/zh/oss/developer-reference/uploadpart) | `PUT /ObjectName?partNumber=...&uploadId=...` | Object / multipart upload | request + response headers | Yes | Caller explicitly provides partNumber/uploadId; official constraints are 1–10,000 parts and 100 KB–5 GB (last part excepted); no automatic splitting. |
| [ListParts](https://help.aliyun.com/zh/oss/developer-reference/listparts) | `GET /ObjectName?uploadId=...` | Object / multipart upload | request + response XML | Yes | Lists uploaded parts for the specified uploadId only; supports `max-parts`/`part-number-marker`; OSS recommends local records rather than rebuilding the part list from this response. |
| [CompleteMultipartUpload](https://help.aliyun.com/zh/oss/developer-reference/completemultipartupload) | `POST /ObjectName?uploadId=...` | Object / multipart upload | request + response XML | Yes | Caller provides the PartNumber + ETag list; does not promise server-side reordering, completion, or extra validation policy. |
| [AbortMultipartUpload](https://help.aliyun.com/zh/oss/developer-reference/abortmultipartupload) | `DELETE /ObjectName?uploadId=...` | Object / multipart upload | request + response headers | Yes | Cancels the specified uploadId only; does not clean up other incomplete multipart tasks. |
| [GetBucketVersioning](https://help.aliyun.com/zh/oss/developer-reference/getbucketversioning) | `GET /?versioning` | Bucket / versioning | request + response XML | Yes (read-only) | Read-only versioning status; a missing `Status` means the bucket has never enabled versioning. `PutBucketVersioning` is covered in section 2.2. |
| [ListBuckets](https://help.aliyun.com/zh/oss/developer-reference/listbuckets) | `GET /` | Service / discovery | request + response XML | Yes | Service-level read (canonical URI `/`); supports `prefix`/`marker`/`max-keys`; returns name, `Region`, `Location`, creation date, storage class, extranet endpoint. `ExtranetEndpoint` is reported only and is never routed to. |
| [ListObjectsV2](https://help.aliyun.com/zh/oss/developer-reference/listobjectsv2) | `GET /?list-type=2` | Bucket / data reads | request + response XML | Yes | Supports `prefix`, `delimiter`, `continuation-token` (exposed as `token`), `start-after`, and `max-keys`; always requests `encoding-type=url`; exposes both continuation cursors and `Contents.RestoreInfo`. Does not fetch owner/version fields or add an aggregate paginator. |
| [ListObjects](https://help.aliyun.com/zh/oss/developer-reference/listobjects) (legacy V1) | `GET /` | Bucket / data reads | request + response XML | Yes | Legacy marker pagination: `prefix`, `marker`, `delimiter`, `max-keys`; always requests `encoding-type=url`; exposes the echoed `Marker` and `NextMarker` explicitly. Returns current object versions only (never versions or delete markers); unmodeled `Contents.Type`/owner/transition fields are outside this slice. No aggregate paginator. |
| [ListObjectVersions](https://help.aliyun.com/zh/oss/developer-reference/listobjectversions) | `GET /?versions` | Bucket / versioning | request + response XML | Yes | Supports `prefix`, `delimiter`, `key-marker`, `version-id-marker`, and `max-keys`; always requests `encoding-type=url`; exposes `KeyMarker`/`VersionIdMarker` and both `Next*` cursors. Entries preserve document order and distinguish `Version` from `DeleteMarker`; delete markers are never presented as current objects. `version-id-marker` is rejected locally without `key-marker`, matching the official contract. Version ids and version-id markers are opaque and are not percent-decoded. No aggregate paginator; version-addressed object reads are limited to the operations listed in section 2.3. |
| [GetObjectMeta](https://help.aliyun.com/zh/oss/developer-reference/getobjectmeta) | `HEAD /ObjectName?objectMeta` | Object / basic operations | request + response headers | Yes | Lightweight metadata-only read; never returns content. Exposes `Content-Length`, `ETag`, `Last-Modified`, `x-oss-transition-time`, `x-oss-last-access-time`, `x-oss-sealed-time`, and `x-oss-version-id`. Supports the documented optional `versionId` query parameter (historical version metadata). A current version that is a delete marker is a 404 service error. |
| [GetObject](https://help.aliyun.com/zh/oss/developer-reference/getobject) | `GET /ObjectName` | Object / basic operations | request + streamed response headers | Yes | Streams the success body without XML buffering; supports `Range`, `If-Match`, and optional `versionId`; exposes ETag, CRC64, content length, and `Content-Range`. CRC64 is not recomputed locally. Error responses are read and classified before a stream is returned. |
| [DeleteObject](https://help.aliyun.com/zh/oss/developer-reference/deleteobject) | `DELETE /ObjectName` | Object / basic operations | request + response headers | Yes | Deletes one object; no `versionId` in this slice. Response exposes `x-oss-version-id` and `x-oss-delete-marker`. |
| [DeleteMultipleObjects](https://help.aliyun.com/zh/oss/developer-reference/deletemultipleobjects) | `POST /?delete` | Object / basic operations | request XML + response XML | Yes | 1-1000 keys; exact-body `Content-MD5`; quiet is caller-selected. Never infers success for a key OSS did not explicitly confirm; quiet blank body confirms only request acceptance. Confirmed and per-key error keys are retained exactly; per-key code/message are credential-scrubbed before exposure. |
| [RestoreObject](https://help.aliyun.com/zh/oss/developer-reference/restoreobject) | `POST /ObjectName?restore` | Object / basic operations | request XML + response headers | Yes | Validates days 1-365 only; class-specific limits (Archive 1-7, Cold/Deep Cold 1-365) remain caller policy. Optional typed tier maps to `JobParameters.Tier`. Outcomes: Started (202), AlreadyRestored (200), InProgress (409 `RestoreAlreadyInProgress`). Parsed `restore_info` is Restored only with `ongoing-request="false"` plus a well-formed expiry HTTP date; otherwise Unknown with the raw value retained. |
| [ListMultipartUploads](https://help.aliyun.com/zh/oss/developer-reference/listmultipartuploads) | `GET /?uploads` | Object / multipart upload | request + response XML | Yes | Supports `prefix`, `key-marker`, `upload-id-marker`, and `max-uploads`; exposes both `NextKeyMarker` and `NextUploadIdMarker`. A decoded `NextKeyMarker` is an opaque query cursor (for example `part%0Aname`), not a request path. No abort/cleanup policy. |
| [GetObjectACL](https://help.aliyun.com/zh/oss/developer-reference/getobjectacl) | `GET /ObjectName?acl` | Object / ACL | response XML | Yes (read-only) | Supports optional `versionId`; without it, the current version. Requires the documented HTTP 200; any other 2xx is a decode error carrying the actual status. Exposes `Owner` and the single `Grant` as typed `ObjectAcl`. The documented values `default`, `private`, `public-read`, and `public-read-write` stay distinct; `default` means the object inherits the bucket ACL. An unrecognized `Grant` is `Unknown` with the exact trimmed text retained and is never coerced to `default`. A missing/duplicate `AccessControlList` or `Grant`, an empty or nested `Grant`, a wrong root, non-whitespace text or CDATA outside the root or stray text inside the document, or malformed XML is a decode error. |
| [PutObjectACL](https://help.aliyun.com/zh/oss/developer-reference/putobjectacl) | `PUT /ObjectName?acl` | Object / ACL | request headers | Yes | Current version only. Sends the typed `x-oss-object-acl`; `ObjectAcl::Unknown` is rejected locally before any request. Exposes the response `x-oss-version-id`. |
| [UploadPartCopy](https://help.aliyun.com/zh/oss/developer-reference/uploadpartcopy) | `PUT /ObjectName?partNumber=...&uploadId=...` with `x-oss-copy-source` | Object / multipart upload | request headers + response XML | Yes | Server-side copy of one part; supports source range, source `versionId`, and source ETag match. A ranged copy must echo the exact `Content-Range`; `CopyPartResult` must contain the part ETag. Does not complete the multipart upload or copy the whole object. |
| [GetObjectTagging](https://help.aliyun.com/zh/oss/developer-reference/getobjecttagging) | `GET /ObjectName?tagging` | Object / tags | response XML + headers | Yes (read-only) | Current version only; exposes the typed tag set and response `x-oss-version-id`. A missing TagSet, duplicate Key/Value, unexpected child, or empty key is a decode error rather than an empty list. |
| [PutObjectTagging](https://help.aliyun.com/zh/oss/developer-reference/putobjecttagging) | `PUT /ObjectName?tagging` | Object / tags | request XML | Yes | Replaces all object tags; at most 10 tags. Keys 1..=128 characters, values up to 256 characters, unique keys, and the documented letters/digits/space/`+-=._:/` alphabet are validated locally. Current version only. |
| [DeleteObjectTagging](https://help.aliyun.com/zh/oss/developer-reference/deleteobjecttagging) | `DELETE /ObjectName?tagging` | Object / tags | response headers | Yes | Removes all object tags; current version only. Exposes the response `x-oss-version-id`. |
| [GetSymlink](https://help.aliyun.com/zh/oss/developer-reference/getsymlink) | `GET /ObjectName?symlink` | Object / symlink | response headers | Yes (read-only) | Requires the documented HTTP 200 and a valid `x-oss-symlink-target`; the target is percent-decoded. Exposes ETag, last-modified, version id, and user metadata. |
| [PutSymlink](https://help.aliyun.com/zh/oss/developer-reference/putsymlink) | `PUT /ObjectName?symlink` | Object / symlink | request headers | Yes | Sends a percent-encoded target; typed object ACL, storage class, and user metadata. Forbids overwrite by default (same versioning caveat as `PutObject`). `ObjectAcl::Unknown` is rejected locally. |
| [CleanRestoredObject](https://help.aliyun.com/zh/oss/developer-reference/cleanrestoredobject) | `POST /ObjectName?cleanRestoredObject` | Object / restore | response headers | Yes | Ends the restored copy of an Archive/Cold Archive object's current version; never deletes the object or a version. A 409 `ArchiveRestore*` condition remains a normal service error. |

### 2.2 Bucket and region operations

These 30 operations are typed and use the same V4 signing and error model. Every `Put*` replaces the whole configuration; every `Get*` read and `DescribeRegions` is read-only. The bucket policy is raw validated JSON, not a typed policy model.

| Operation | REST request | Official category | Typed surface | Covered | Explicit boundary |
|---|---|---|---|---|---|
| [DescribeRegions](https://help.aliyun.com/zh/oss/developer-reference/describeregions) | `GET /?regions` | Region / discovery | request + response XML | Yes (read-only) | Optional `regions` filter (1..=255 printable ASCII). Returns typed region IDs and internet/internal/accelerate endpoints; endpoints are reported only and never routed to. |
| [PutBucket](https://help.aliyun.com/zh/oss/developer-reference/putbucket) | `PUT /` | Bucket / basics | request XML + headers | Yes | Creates a bucket; optional storage class, `LRS`/`ZRS` redundancy, initial ACL, and resource group. Repeating it against an existing bucket can modify metadata; it never creates objects. |
| [DeleteBucket](https://help.aliyun.com/zh/oss/developer-reference/deletebucket) | `DELETE /` | Bucket / basics | response headers | Yes | One DELETE; leaves OSS's "bucket must be empty" rule to the service. Never deletes objects or versions first. |
| [GetBucketInfo](https://help.aliyun.com/zh/oss/developer-reference/getbucketinfo) | `GET /?bucketInfo` | Bucket / basics | response XML | Yes (read-only) | Typed subset of documented fields: name, location, endpoints, ACL (with raw unknown grant), owner, storage class, redundancy, encryption, versioning, transfer acceleration, replication, logging destination, comment, Block Public Access, resource type. Unmodeled elements are ignored. |
| [GetBucketLocation](https://help.aliyun.com/zh/oss/developer-reference/getbucketlocation) | `GET /?location` | Bucket / basics | response XML | Yes (read-only) | Returns the location constraint; an empty document yields `None`. |
| [GetBucketStat](https://help.aliyun.com/zh/oss/developer-reference/getbucketstat) | `GET /?stat` | Bucket / basics | response XML | Yes (read-only) | Typed `u64` counters: total and per-class storage/object counts, multipart parts/uploads, delete markers, live channels, last-modified time. Absent fields stay `None`. |
| [GetBucketAcl](https://help.aliyun.com/zh/oss/developer-reference/getbucketacl) | `GET /?acl` | Bucket / ACL | response XML | Yes (read-only) | Typed single grant plus raw text. `Unknown` is retained and never coerced to `private`. |
| [PutBucketAcl](https://help.aliyun.com/zh/oss/developer-reference/putbucketacl) | `PUT /?acl` | Bucket / ACL | request headers | Yes | Sends `x-oss-acl`; only `private`, `public-read`, and `public-read-write` can be written. `Unknown` is rejected locally. |
| [PutBucketVersioning](https://help.aliyun.com/zh/oss/developer-reference/putbucketversioning) | `PUT /?versioning` | Bucket / versioning | request XML | Yes | Accepts only `Enabled` or `Suspended`; read-only `NeverEnabled`/`Unknown` states are rejected locally. |
| [GetBucketLifecycle](https://help.aliyun.com/zh/oss/developer-reference/getbucketlifecycle) | `GET /?lifecycle` | Bucket / lifecycle | response XML | Yes (read-only) | Typed common rule fields, not a full lifecycle model: unmodeled elements anywhere in the rule tree (including the old Go SDK's absolute `Date`) are a decode error instead of being dropped, because a later replacement PUT would delete them. Read-only `AtimeBase` is the sole intentionally ignored annotation. Unknown status/storage class values are retained on read. |
| [PutBucketLifecycle](https://help.aliyun.com/zh/oss/developer-reference/putbucketlifecycle) | `PUT /?lifecycle` | Bucket / lifecycle | request XML | Yes | Full replacement; 1..=1000 rules. Validates expiry/transition/abort/noncurrent actions, mutually exclusive `Days`/`CreatedBeforeDate`, dates, prefixes (<=1023 bytes), rule IDs (<=256 chars), <=100 `Not` filters, tag limits, positive object-size bounds with greater < less, and documented transition storage classes. Rules with no action are rejected. The default omits `x-oss-allow-same-action-overlap`; `put_bucket_lifecycle_allow_same_action_overlap` explicitly sends `true` for overlapping same-action prefixes. |
| [DeleteBucketLifecycle](https://help.aliyun.com/zh/oss/developer-reference/deletebucketlifecycle) | `DELETE /?lifecycle` | Bucket / lifecycle | response headers | Yes | Removes the lifecycle configuration only; no objects are affected by the SDK. |
| [GetBucketCors](https://help.aliyun.com/zh/oss/developer-reference/getbucketcors) | `GET /?cors` | Bucket / CORS | response XML | Yes (read-only) | Typed rules and `ResponseVary`; unknown methods are retained as `Unknown`. |
| [PutBucketCors](https://help.aliyun.com/zh/oss/developer-reference/putbucketcors) | `PUT /?cors` | Bucket / CORS | request XML | Yes | Full replacement; 1..=20 rules. Every rule requires an origin and method; values are <=1024 bytes and reject control/XML-special characters and invalid wildcards. `Unknown` methods are rejected locally. |
| [DeleteBucketCors](https://help.aliyun.com/zh/oss/developer-reference/deletebucketcors) | `DELETE /?cors` | Bucket / CORS | response headers | Yes | Removes all CORS rules. |
| [GetBucketLogging](https://help.aliyun.com/zh/oss/developer-reference/getbucketlogging) | `GET /?logging` | Bucket / logging | response XML | Yes (read-only) | Typed target bucket, raw target prefix, and optional logging role; absent `LoggingEnabled` means logging is off. |
| [PutBucketLogging](https://help.aliyun.com/zh/oss/developer-reference/putbucketlogging) | `PUT /?logging` | Bucket / logging | request XML | Yes | Enables logging to a validated target bucket; prefix <=1023 bytes; optional role 1..=255 ASCII-safe characters. Never writes logs itself. |
| [DeleteBucketLogging](https://help.aliyun.com/zh/oss/developer-reference/deletebucketlogging) | `DELETE /?logging` | Bucket / logging | response headers | Yes | Disables access logging. |
| [GetBucketEncryption](https://help.aliyun.com/zh/oss/developer-reference/getbucketencryption) | `GET /?encryption` | Bucket / encryption | response XML | Yes (read-only) | One typed default-encryption rule. Unrecognized algorithms/data-encryption values are retained as `Other` and cannot be written back. |
| [PutBucketEncryption](https://help.aliyun.com/zh/oss/developer-reference/putbucketencryption) | `PUT /?encryption` | Bucket / encryption | request XML | Yes | One rule; `AES256`, `KMS`, or `SM4`. KMS key id/data encryption are only valid for `KMS`; key id <=1024 bytes. |
| [DeleteBucketEncryption](https://help.aliyun.com/zh/oss/developer-reference/deletebucketencryption) | `DELETE /?encryption` | Bucket / encryption | response headers | Yes | Removes the default bucket encryption rule. |
| [GetBucketTags](https://help.aliyun.com/zh/oss/developer-reference/getbuckettags) | `GET /?tagging` | Bucket / tags | response XML | Yes (read-only) | Typed bucket tags; a tag without a key is a decode error. |
| [PutBucketTags](https://help.aliyun.com/zh/oss/developer-reference/putbuckettags) | `PUT /?tagging` | Bucket / tags | request XML | Yes | Full replacement; 1..=20 tags. Keys <=64 bytes, values <=128 bytes, unique keys; keys cannot start with `http://`, `https://`, or `Aliyun`. |
| [DeleteBucketTags](https://help.aliyun.com/zh/oss/developer-reference/deletebuckettags) | `DELETE /?tagging` | Bucket / tags | response headers | Yes | Removes bucket tags only; object tags are untouched. |
| [GetBucketPolicy](https://help.aliyun.com/zh/oss/developer-reference/getbucketpolicy) | `GET /?policy` | Bucket / policy | raw JSON response | Yes (read-only) | Returns the exact UTF-8 JSON document after validating that the root is a JSON object. Not parsed into a typed policy AST. |
| [PutBucketPolicy](https://help.aliyun.com/zh/oss/developer-reference/putbucketpolicy) | `PUT /?policy` | Bucket / policy | raw JSON request | Yes | Full replacement with an opaque JSON string validated locally: object root, non-empty string `Version`, `Statement` array of objects with `Allow`/`Deny` effects, <=16 KiB total, <=4095-byte keys/strings. |
| [DeleteBucketPolicy](https://help.aliyun.com/zh/oss/developer-reference/deletebucketpolicy) | `DELETE /?policy` | Bucket / policy | response headers | Yes | Removes the bucket policy. |
| [GetBucketPublicAccessBlock](https://help.aliyun.com/zh/oss/developer-reference/getbucketpublicaccessblock) | `GET /?publicAccessBlock` | Bucket / Block Public Access | response XML | Yes (read-only) | Requires the documented `BlockPublicAccess` boolean; any other shape is a decode error. |
| [PutBucketPublicAccessBlock](https://help.aliyun.com/zh/oss/developer-reference/putbucketpublicaccessblock) | `PUT /?publicAccessBlock` | Bucket / Block Public Access | request XML | Yes | Models only the single `BlockPublicAccess` boolean. There is no `Default`; `new(bool)` makes the security choice explicit. Writing `false` (or deleting the block) can let existing bucket/object ACL or policy grants take effect, especially without an account-level block. |
| [DeleteBucketPublicAccessBlock](https://help.aliyun.com/zh/oss/developer-reference/deletebucketpublicaccessblock) | `DELETE /?publicAccessBlock` | Bucket / Block Public Access | response headers | Yes | Removes the Block Public Access configuration. Deleting it can let existing public grants take effect, especially without an account-level block; this does not make the bucket public by itself. |

### 2.3 Typed-model boundary

- Request and success responses use this SDK's own typed models; raw XML is not the public primary interface. The one deliberate JSON exception is the bucket policy: `GetBucketPolicyResponse.policy` and `PutBucketPolicy` are the exact opaque document, validated but not parsed into a typed policy AST.
- Only fields declared by the model documentation are in scope. Unmodeled response headers, XML elements, or request options are outside the contract, even if the service or official page exposes them. `GetBucketInfo` and `GetBucketStat` expose typed subsets, not exhaustive response models.
- Bucket/region `Put*` operations replace the whole configuration. `LifecycleConfiguration` models common documented fields but is not a full model: `GetBucketLifecycle` fails closed on unmodeled elements (including the old absolute `Date`; read-only `AtimeBase` is the sole ignored annotation) instead of dropping them, since a later replacement PUT would delete them. It validates limits locally (1..=1000 rules, <=100 `Not` filters, 1023-byte prefixes, 256-character rule IDs, tag limits, positive ordered object-size bounds, documented transition classes, exclusive `Days`/`CreatedBeforeDate`, and at least one action); same-action overlap is opt-in via `put_bucket_lifecycle_allow_same_action_overlap`. `CorsConfiguration` validates 1..=20 rules and its documented wildcard/header constraints. `PutBucketTags` validates 1..=20 tags with 64-byte keys and 128-byte values; object tagging is separate and limited to 10 tags.
- Every typed operation has an exhaustive `Operation` variant. The 30 bucket/region variants were added to `Operation`, `as_str`, and `may_mutate` (18 mutating, 12 read-only).
- Optional response fields use optional types; missing values are not automatically defaulted. For example, a missing `GetBucketVersioning.Status` means "never enabled", not `Suspended`.
- `HeadObject::send_with_copy_metadata()` is exact-or-`None`: duplicate standard/`x-oss-meta-*` headers, non-UTF-8 or otherwise unsendable values, an empty metadata name, `x-oss-persistent-headers`, any response header outside the strict protocol/service allowlist, or an ambiguous/unsupported server-side encryption observation make it `None` (individual custom persistent headers are never echoed). Supported encryption observations are plaintext (absent), `AES256` without a key id, and `KMS` with one exact non-empty key id; an orphan key id, `AES256` with a key id, `KMS` without a key id, duplicate/empty/non-UTF-8 encryption headers, another algorithm, any `x-oss-server-side-data-encryption`, or a raw/parsed mismatch (trimming-only match, control filtering, parser-cap truncation, or a value not sendable unchanged) is `None`. Ordinary `send()` is unchanged. `CopyObject::preserve_metadata` replays only that allowlist and adds no HEAD observation, encryption, ACL, or tag value implicitly; its empty/case-duplicate user-metadata validation is replay-only. `ObjectAcl::Unknown` is never sent.
- `Content-Language` is included from the official standard-metadata list, but the REST `CopyObject`/`HeadObject` request/response tables do not list it separately. Loopback tests prove only that the SDK sends and signs it; acceptance by the service is not independently verified here.
- A `GetObjectACL` response never defaults a missing, duplicate, empty, or unrecognized `Grant`: malformed shapes, non-whitespace text/CDATA outside the root, a non-200 2xx status, or stray text are decode errors and an unrecognized value is `ObjectAcl::Unknown`, never `default`.
- The SDK provides no generic paginator; `ListParts`, `ListBuckets`, `ListObjectsV2`, `ListObjects`, `ListObjectVersions`, and `ListMultipartUploads` expose their documented pagination parameters and cursors only.
- List response models never infer deletion success for an omitted key: `DeleteMultipleObjects` reports only keys OSS explicitly confirms. In quiet mode a blank success body confirms only that the batch was accepted.
- Error responses guarantee only the error model actually used by this slice; a complete OSS error-code enumeration is not promised. Known auth, signature, region, object-state, not-found, and timeout conditions are classified conservatively. A wrong-region `Endpoint` hint is retained only as a normalized bare hostname; reflected credential material (including case-normalized or percent-encoded forms) drops it, and the SDK never routes to the hint.
- The crate's rustdoc/tests are the source of truth for fields; this table neither copies official field tables nor implies field completeness.

## 3. Official REST taxonomy

The entries below are official operation-category starting points, used only as a future coverage map; they do not reproduce official documentation. The Current scope column describes the current slice only.

### 3.1 Layers

| Layer | Official entry | Contents | Current scope |
|---|---|---|---|
| Service | [Service operations](https://help.aliyun.com/zh/oss/developer-reference/service-operations/) | `ListBuckets` and other account-level discovery | `ListBuckets`; other discovery not covered |
| Region | [Region operations](https://help.aliyun.com/zh/oss/developer-reference/region-operations/) | `DescribeRegions` and other endpoint discovery | `DescribeRegions` is covered read-only; other endpoint discovery is not covered |
| Bucket data reads | [Bucket operations](https://help.aliyun.com/zh/oss/developer-reference/bucket-operations/) / [Basic operations](https://help.aliyun.com/zh/oss/developer-reference/basic-operations/) | `ListObjects`, `ListObjectsV2`, and other bucket-level listings | `ListObjectsV2` and legacy `ListObjects` are covered; `ListObjectVersions` is covered under the versioning family; other listings are not covered |
| Bucket control plane | [Bucket operations](https://help.aliyun.com/zh/oss/developer-reference/bucket-operations/) | Create/delete Bucket and all configuration subfamilies | 30 typed bucket/region operations are covered (section 2.2): basics/info/stat/location, ACL, versioning write, lifecycle, CORS, logging, encryption, tags, policy, Block Public Access, `DescribeRegions`. Website, referer, replication, inventory, WORM, access points, resource groups, and other families remain uncovered |
| Object data plane | [Object operations](https://help.aliyun.com/zh/oss/developer-reference/object-operations/) | Upload, download, delete, copy, restore, multipart, ACL, symlink, tags | 26 of the 28 object/service operations are Object-family (including multipart, `ListMultipartUploads`, ACL write, symlinks, object tags, and `CleanRestoredObject`); the remaining object gaps are `AppendObject`/`SealAppendObject`, `SelectObject`/`CreateSelectObjectMeta`, object WORM, and object processing |
| Specialized resource models | [API reference index](https://help.aliyun.com/zh/oss/developer-reference/api-reference/) | Vectors, Tables, AI VibeFlow, Resource pool QoS, LiveChannel, OSS Agent | Not covered |
| Non-REST / adjacent | [OSS-HDFS service](https://help.aliyun.com/zh/oss/user-guide/oss-hdfs/) | HDFS-semantics access service, not an OSS REST operation category | Not applicable |

### 3.2 Bucket control-plane families

The current slice implements part of each of the following groups: basics, ACL, versioning (read and write), lifecycle, CORS, logging, encryption, tags, policy, and Block Public Access. The rest are an index only; the official pages are authoritative. Grouping is an index, not a promise.

| Group | Official entry | Includes (examples) |
|---|---|---|
| Basics and bucket lifecycle | [Basic operations](https://help.aliyun.com/zh/oss/developer-reference/basic-operations/) | `PutBucket`, `DeleteBucket`, `GetBucketInfo`, `GetBucketLocation`, `GetBucketStat` |
| Permissions and access | [ACL](https://help.aliyun.com/zh/oss/developer-reference/acl/), [Policy](https://help.aliyun.com/zh/oss/developer-reference/authorization-policy/), [BlockAccess](https://help.aliyun.com/zh/oss/developer-reference/bllock-public-access-api/), [RequestPayment](https://help.aliyun.com/zh/oss/developer-reference/pay-by-requester/) | Bucket ACL, bucket policy, block public access, requester pays |
| Versioning | [Versioning](https://help.aliyun.com/zh/oss/developer-reference/versioning-1/) | `PutBucketVersioning`, `GetBucketVersioning`, `ListObjectVersions`; current scope is read-only |
| Lifecycle and replication | [Lifecycle](https://help.aliyun.com/zh/oss/developer-reference/lifecycle-2/), [Replication](https://help.aliyun.com/zh/oss/developer-reference/replication/) | Lifecycle rules, cross-region replication and RTC |
| Assets and audit | [Inventory](https://help.aliyun.com/zh/oss/developer-reference/inventory-1/), [Logging](https://help.aliyun.com/zh/oss/developer-reference/logging-3/), [AccessMonitor](https://help.aliyun.com/zh/oss/developer-reference/access-tracking/), [Data Indexing](https://help.aliyun.com/zh/oss/developer-reference/data-indexing/) | Inventory, access logs, access tracking, metadata indexing |
| Hosting and domains | [Website](https://help.aliyun.com/zh/oss/developer-reference/static-websites/), [CORS](https://help.aliyun.com/zh/oss/developer-reference/cors-2/), [Referer](https://help.aliyun.com/zh/oss/developer-reference/hotlink-protection-2/), [CNAME](https://help.aliyun.com/zh/oss/developer-reference/cname/), [TLS](https://help.aliyun.com/zh/oss/developer-reference/transport-layer-security/) | Static websites, CORS, hotlink protection, custom domains, TLS |
| Content and metadata | [Tags](https://help.aliyun.com/zh/oss/developer-reference/tagging/), [Encryption](https://help.aliyun.com/zh/oss/developer-reference/encryption/), [Image Style](https://help.aliyun.com/zh/oss/developer-reference/image-style/) | Bucket tags, encryption rules, image styles |
| Storage and redundancy | [TransferAcceleration](https://help.aliyun.com/zh/oss/developer-reference/transfer-acceleration-4/), [RedundancyTransition](https://help.aliyun.com/zh/oss/developer-reference/redundancy-transition/), [ArchiveDirectRead](https://help.aliyun.com/zh/oss/developer-reference/archivedirect-reading/), [WORM](https://help.aliyun.com/zh/oss/developer-reference/retention-policy/) | Transfer acceleration, redundancy transition, archive direct read, compliance retention |
| Access and protection | [AccessPoint](https://help.aliyun.com/zh/oss/developer-reference/access-point-accessspoint/), [Object FC AccessPoint](https://help.aliyun.com/zh/oss/developer-reference/object-fc-access-point/), [Anti-DDoS](https://help.aliyun.com/zh/oss/developer-reference/anti-ddos-pro/), [Resource Group](https://help.aliyun.com/zh/oss/developer-reference/resource-groups/) | Access points, object FC access points, Anti-DDoS, resource groups |

### 3.3 Object data-plane families

| Group | Official entry | Includes (examples) | Current scope |
|---|---|---|---|
| Basic operations | [Basic operations](https://help.aliyun.com/zh/oss/developer-reference/basic-operations-1/) | `PutObject`, `GetObject`, `HeadObject`, `CopyObject`, `AppendObject`, `SealAppendObject`, `DeleteObject`, `DeleteMultipleObjects`, `RestoreObject`, `CleanRestoredObject`, `SelectObject`, and more | `PutObject`, `GetObject`, `HeadObject`, `CopyObject`, `DeleteObject`, `DeleteMultipleObjects`, `RestoreObject`, `CleanRestoredObject`, `GetObjectMeta`; `AppendObject`, `SealAppendObject`, `SelectObject` not covered |
| Multipart upload | [Multipart upload](https://help.aliyun.com/zh/oss/developer-reference/multipart-upload-2/) | `InitiateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `ListMultipartUploads`, `ListParts` | All seven covered |
| Object ACL | [PutObjectACL](https://help.aliyun.com/zh/oss/developer-reference/putobjectacl), [GetObjectACL](https://help.aliyun.com/zh/oss/developer-reference/getobjectacl) | Read/write object ACL | Both covered; `GetObjectAcl` accepts optional `versionId`, `PutObjectAcl` is current-version only |
| Symlinks | [PutSymlink](https://help.aliyun.com/zh/oss/developer-reference/putsymlink), [GetSymlink](https://help.aliyun.com/zh/oss/developer-reference/getsymlink) | Create/read symlinks | Both covered, current version only |
| Object tags | [PutObjectTagging](https://help.aliyun.com/zh/oss/developer-reference/putobjecttagging), [GetObjectTagging](https://help.aliyun.com/zh/oss/developer-reference/getobjecttagging), [DeleteObjectTagging](https://help.aliyun.com/zh/oss/developer-reference/deleteobjecttagging) | Add/get/delete object tags | All three covered, current version only |

### 3.4 Specialized and adjacent APIs

These are specialized families with their own official entry points. They are not part of current core object coverage and do not automatically enter the core roadmap.

| Family | Official entry | Description |
|---|---|---|
| OSS Vectors | [OSS Vectors operations](https://help.aliyun.com/zh/oss/developer-reference/apis-for-operations-on-vector-buckets/) | Vector buckets, indexes, and vector data; separate resource model and JSON semantics |
| OSS Tables | [OSS Tables operations](https://help.aliyun.com/zh/oss/developer-reference/tablebucket-api/) | TableBucket, Namespace, and Table resources |
| AI VibeFlow | [AI VibeFlow operations](https://help.aliyun.com/zh/oss/developer-reference/ai-vibeflow-operation/) | DataPipeline configuration management (create, read, list, delete, pause, restart) |
| Resource pool QoS | [Resource pool QoS operations](https://help.aliyun.com/zh/oss/developer-reference/resource-pool-qos-operations/) | Resource pools; bucket/requester/priority throttling |
| LiveChannel | [LiveChannel operations](https://help.aliyun.com/zh/oss/developer-reference/livechannel-operations/) | RTMP push and HLS playlists |
| OSS Agent | [OSS Agent operations](https://help.aliyun.com/zh/oss/developer-reference/oss-agent-api-operations/) | Sessions, confirmations, interrupts, A2A; JSON/SSE semantics |
| OSS-HDFS | [OSS-HDFS service](https://help.aliyun.com/zh/oss/user-guide/oss-hdfs/) | Separate service with HDFS access semantics, not an OSS REST category; not counted in this REST SDK's coverage |

## 4. Planned high-priority families

Sorted by whether the object lifecycle becomes closed, not by operation count. Everything outside section 2 is **not covered**; these are only candidates for the next batches.

| Priority | Family | Key operations | Official entry | Gap |
|---|---|---|---|---|
| P1 | Download | `GetObjectMeta` (covered in v0.2) | [GetObjectMeta](https://help.aliyun.com/zh/oss/developer-reference/getobjectmeta) | Covered; metadata-only read. `GetObject` streaming, Range, and conditional requests are covered. |
| P1 | Listing | `ListObjects` (legacy), `ListObjectVersions`, `ListObjectsV2` (all covered in v0.2) | [ListObjects](https://help.aliyun.com/zh/oss/developer-reference/listobjects), [ListObjectVersions](https://help.aliyun.com/zh/oss/developer-reference/listobjectversions), [ListObjectsV2](https://help.aliyun.com/zh/oss/developer-reference/listobjectsv2) | V1 marker pagination, V2 continuation-token pagination, and version listing are covered; neither adds an aggregate paginator. V1/ListObjectVersions reject malformed/truncation-less responses as decode errors, accept XML-1.0-inexpressible filters via `encoding-type=url`, and recognize `STANDARD` as the Standard storage class in version listings. |
| P1 | Deletion | Versioned delete semantics (`DeleteObject`/`DeleteMultipleObjects` are covered) | [DeleteObject](https://help.aliyun.com/zh/oss/developer-reference/deleteobject), [DeleteMultipleObjects](https://help.aliyun.com/zh/oss/developer-reference/deletemultipleobjects) | No `versionId`; delete markers are reported but version addressing is not modeled. |
| P1 | Restore | `CleanRestoredObject` (covered with `RestoreObject` and parsed restore state) | [CleanRestoredObject](https://help.aliyun.com/zh/oss/developer-reference/cleanrestoredobject) | Current-version restore and cleanup are covered; version-addressed restore remains. |
| P1 | Multipart gaps | `UploadPartCopy` (covered with `ListMultipartUploads`) | [UploadPartCopy](https://help.aliyun.com/zh/oss/developer-reference/uploadpartcopy) | All seven multipart wrappers are covered; no aggregate transfer manager is promised. |
| P2 | Bucket discovery | `DescribeRegions`, `GetBucketInfo`, `GetBucketLocation`, `GetBucketStat` (all covered read-only with `ListBuckets`) | [DescribeRegions](https://help.aliyun.com/zh/oss/developer-reference/describeregions), [GetBucketInfo](https://help.aliyun.com/zh/oss/developer-reference/getbucketinfo), [GetBucketLocation](https://help.aliyun.com/zh/oss/developer-reference/getbucketlocation), [GetBucketStat](https://help.aliyun.com/zh/oss/developer-reference/getbucketstat) | Covered read-only as typed operations; `GetBucketInfo`/`GetBucketStat` are typed subsets, not exhaustive field models. |
| P2 | Object subresources | ACL, symlinks, object tags (covered for the current version) | See 3.3 | `PutObjectACL`, symlinks, and object tags are covered current-version only. Object WORM, object processing, and select remain. |
| P2 | Version addressing | `versionId` on Get/Head/ACL/Meta and explicit `UploadPartCopy` source version | [Versioning](https://help.aliyun.com/zh/oss/developer-reference/versioning-1/) | `HeadObject`, `GetObject`, `GetObjectAcl`, and `GetObjectMeta` accept `versionId`; `UploadPartCopy` accepts a source version, while `CopyObject` only reports the copied source version and always copies the current source. Delete/tagging/symlink version addressing remains unmodeled. |
| P3 | Bucket control plane | ACL, Lifecycle, CORS, Logging, Encryption, Tags, Policy, Block Public Access, bucket basics/region (all covered); Website, Referer, Replication, Inventory, WORM, AccessPoint, etc. remain | See 3.2 | The 30-operation slice is bounded and typed except the raw JSON policy. The remaining families are large and unscheduled by default; no full control-plane claim. |

## 5. Phased roadmap

Phases are work splits, not date commitments; each phase can shrink independently, and later phases are decided by the user in separate sessions. Before each phase exits: operations/fields are updated per the rules above, official links are traceable, V4 signature tests pass, and typed request/response tests pass. Real cloud calls are not required.

| Phase | Scope | Goal | Exit criteria | Explicitly not doing |
|---|---|---|---|---|
| v0.1.0 (done) | The first nine operations in section 2 | Close ObjPort's original slice | All nine rows have typed models and tests; V4 and request/response fixture tests are reproducible | Other Object operations, control-plane writes, specialized families |
| Task 1 (done 2026-12-03) | `GetObject`, `ListObjectsV2`, `DeleteObject`, `DeleteMultipleObjects`, `RestoreObject`, `ListMultipartUploads`, `ListBuckets` | Close the browser read/delete/restore loop | Exact signed request tests, streamed/truncated read tests, empty/truncated page tests, delete MD5/quiet/per-key tests, restore outcomes, parsed restore state, and error classification tests pass; no live-cloud call | `GetObjectMeta`, legacy `ListObjects`, `ListObjectVersions`, `UploadPartCopy`, `CleanRestoredObject`, version addressing, control-plane writes |
| ACL read (done 2026-12-04) | `GetObjectACL` | Read-only object ACL inspection for ObjPort | Exact signed `?acl` request; documented HTTP 200 required; `default`/`private`/`public-read`/`public-read-write` stay distinct; unknown `Grant` retained as `Unknown`; malformed documents, including outer text/CDATA, are decode errors with the actual status; `RequestId`/`EC` retained; no live-cloud call | `PutObjectACL`, bucket ACL, versionId |
| Copy metadata replay (SDK follow-up, loopback-tested 2026-12-04) | `HeadObject::send_with_copy_metadata` + `CopyObject` REPLACE metadata + typed object ACL | Let ObjPort preserve writable source metadata on a same-key class-change copy and set ACL explicitly | Exact signed HEAD-to-COPY round trip; `HeadObjectResponse` shape unchanged; all six standard writable headers plus `x-oss-meta-*`; `None` for `x-oss-persistent-headers`/individual custom headers/duplicate/non-UTF-8; `None` for ambiguous/unsupported encryption (orphan SSE key id, `AES256` with a key id, `KMS` without a key id, duplicate/empty/non-UTF-8 encryption headers, another algorithm, any `x-oss-server-side-data-encryption`, and any raw/parsed mismatch such as trimming-only, control-filtered, or parser-cap-truncated values) while plaintext/`AES256`-no-key/exact-key-id `KMS` stay replayable and ordinary `send()` is unchanged; replay-only empty/case-duplicate rejection; `ObjectAcl::Unknown` rejected before the request; plain-copy defaults unchanged; no live-cloud call | New OSS operation, `UploadPartCopy`, `PutObjectAcl`, tag options, automatic SSE/ACL/tag preservation |
| v0.2 | `GetObjectMeta`, `ListObjects`, `ListObjectVersions` | Fill read/traversal compatibility gaps | Pagination/version listing behavior and empty results are tested; no forced caching of whole objects | Deletion/restore changes, part copy |
| v0.3 object subresources (done 2026-12-05) | `UploadPartCopy`, `CleanRestoredObject`, `PutObjectAcl`, symlinks, object tagging | Close the remaining restore/part-copy/object-subresource loop | Exact signed wire tests and local validation pass; version addressing on Get/Head/ACL/Meta | Append/select/object WORM |
| v0.3 bucket/region (done 2026-12-05) | 30 bucket/region operations | Close the bounded control-plane slice | Typed models and loopback tests for every operation; policy remains raw validated JSON; lifecycle/CORS/tag limits enforced locally | Full control plane and unlisted families |
| v0.4 (done 2026-12-05) | `DescribeRegions`, `GetBucketInfo`, `GetBucketLocation`, `GetBucketStat`; read `versionId` parameters | Read-only diagnostics and version addressing | Runs with read-only permissions; versioned Get/Head/ACL/Meta behavior is tested | Version addressing on delete/tagging/symlink |
| v0.5 (partial) | Bucket configuration reads and writes for the listed families | Extend the typed configuration slice | Each family gets its own scope, models, and tests; no "all-in-one" claims | Remaining families (website, referer, replication, inventory, WORM, access points, etc.), all optional fields |
| Specialized track | Vectors, Tables, AI VibeFlow, QoS, LiveChannel, OSS Agent | Independent resource/protocol models | Independent design, entry points, and tests; not mixed into the core object table | Automatic inclusion in the core SDK |
| Non-REST track | OSS-HDFS | Independent access service | Separate product decision | Counting toward this REST SDK's coverage |

## 6. Status terms and maintenance

- `Covered` — explicitly promised by this slice; not proof of complete implementation.
- `Not covered` — the repository currently has no corresponding public API/typed model, or only scattered internal code.
- `Yes (read-only)` — read only; no same-family write.
- `Yes (raw JSON)` — the payload is the exact opaque JSON document, validated locally but not represented as a typed AST.
- `Not applicable` — not an OSS REST operation; cannot be counted in this table.

Maintenance rules:

1. Adding an operation or a promised field must update this table, the official links, and the tests in the same change.
2. Removing or downgrading coverage must also update this table in the same change; no stale "supported" claims.
3. Do not write "full support", "all optional fields", or "complete OSS" unless per-operation, per-field evidence exists.
4. Code and rustdoc are the source of truth for fields; this table defines scope, boundaries, and phases only.
5. Official categories change. Reopen the section 7 entries before each phase; do not treat an old snapshot as current fact.

## 7. Official sources

All entries below are Alibaba Cloud official pages or official repositories accessed on 2026-12-02 and 2026-12-03. They are linked only, not reproduced in full.

| Source | URL |
|---|---|
| API overview (all operation entry points) | https://help.aliyun.com/zh/oss/developer-reference/list-of-operations-by-function |
| API reference index | https://help.aliyun.com/zh/oss/developer-reference/api-reference/ |
| Official SDK reference list | https://help.aliyun.com/zh/oss/developer-reference/sdk-code-samples/ |
| V4 signatures | https://help.aliyun.com/zh/oss/developer-reference/recommend-to-use-signature-version-4 |
| Common HTTP headers | https://help.aliyun.com/zh/oss/developer-reference/common-http-headers |
| Regions and endpoints | https://help.aliyun.com/zh/oss/user-guide/regions-and-endpoints |
| Service operations | https://help.aliyun.com/zh/oss/developer-reference/service-operations/ |
| Region operations | https://help.aliyun.com/zh/oss/developer-reference/region-operations/ |
| Bucket operations | https://help.aliyun.com/zh/oss/developer-reference/bucket-operations/ |
| Object operations | https://help.aliyun.com/zh/oss/developer-reference/object-operations/ |
| Multipart upload | https://help.aliyun.com/zh/oss/developer-reference/multipart-upload-2/ |
| Versioning | https://help.aliyun.com/zh/oss/developer-reference/versioning-1/ |
| ListBuckets | https://help.aliyun.com/zh/oss/developer-reference/listbuckets |
| ListObjects (legacy V1) | https://help.aliyun.com/zh/oss/developer-reference/listobjects |
| ListObjectVersions | https://help.aliyun.com/zh/oss/developer-reference/listobjectversions |
| ListObjectsV2 | https://help.aliyun.com/zh/oss/developer-reference/listobjectsv2 |
| GetObjectMeta | https://help.aliyun.com/zh/oss/developer-reference/getobjectmeta |
| HeadObject | https://help.aliyun.com/zh/oss/developer-reference/headobject |
| CopyObject | https://help.aliyun.com/zh/oss/developer-reference/copyobject |
| Manage object metadata | https://www.alibabacloud.com/help/en/oss/user-guide/manage-object-metadata-10 |
| Configure object preview (Content-Type + REPLACE evidence) | https://www.alibabacloud.com/help/en/oss/how-to-ensure-an-object-is-previewed-when-you-access-the-object |
| Individual custom response headers (fail-closed evidence) | https://developer.aliyun.com/article/499171 |
| GetObject | https://help.aliyun.com/zh/oss/developer-reference/getobject |
| DeleteObject | https://help.aliyun.com/zh/oss/developer-reference/deleteobject |
| DeleteMultipleObjects | https://help.aliyun.com/zh/oss/developer-reference/deletemultipleobjects |
| RestoreObject | https://help.aliyun.com/zh/oss/developer-reference/restoreobject |
| ListMultipartUploads | https://help.aliyun.com/zh/oss/developer-reference/listmultipartuploads |
| OSS Vectors | https://help.aliyun.com/zh/oss/developer-reference/apis-for-operations-on-vector-buckets/ |
| OSS Tables | https://help.aliyun.com/zh/oss/developer-reference/tablebucket-api/ |
| AI VibeFlow | https://help.aliyun.com/zh/oss/developer-reference/ai-vibeflow-operation/ |
| Resource pool QoS | https://help.aliyun.com/zh/oss/developer-reference/resource-pool-qos-operations/ |
| LiveChannel | https://help.aliyun.com/zh/oss/developer-reference/livechannel-operations/ |
| OSS Agent | https://help.aliyun.com/zh/oss/developer-reference/oss-agent-api-operations/ |
| OSS-HDFS | https://help.aliyun.com/zh/oss/user-guide/oss-hdfs/ |
| OSS and Amazon S3 compatibility | https://help.aliyun.com/zh/oss/developer-reference/compatibility-with-amazon-s3-1/ |
| Official Rust V2 preview repository | https://github.com/aliyun/alibabacloud-oss-rust-sdk-v2 |
