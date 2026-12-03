# OSS Rust SDK API Coverage

**Repository:** `oss-native-sdk` (standalone crate)  
**Status:** current scope contract; v0.1.0 extended 2026-12-03 with the Task 1
browser operations (list/download/delete/restore) and 2026-12-04 with read-only
`GetObjectACL` plus exact `CopyObject` metadata replay and a typed object-ACL
option. Documentation reviewed 2026-12-04.
**Target API:** Alibaba Cloud OSS REST API (China site); async Rust; native V4 signing (`OSS4-HMAC-SHA256`)  
**Boundary:** This document records official documentation and scope decisions only. It used no cloud credentials, made no OSS request, and incurred no charges. It does not modify the ObjPort application, other repositories, or `.git`.  
**Framing:** This table defines what is promised, not proof that the full API is implemented. The current slice serves only ObjPort's browser/document workflow; everything else is a backlog for later sessions, not a schedule.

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
- `GetBucketVersioning` is the only control-plane read; it does not mean control-plane write support has started.
- This table does not issue conclusions such as "full OSS", "all APIs", or "all optional fields".

### 1.2 Explicitly not promised

- No promise of all REST operations, all request headers, response headers, XML elements, or error codes.
- No control plane other than `GetBucketVersioning`, including basic Bucket CRUD, bucket ACL, Policy, Lifecycle, CORS, Logging, Replication, Inventory, Website, Tags, Encryption, WORM, AccessPoint, and similar families. `ListBuckets` is a service-level read and does not start control-plane write support.
- No object ACL mutation. `GetObjectACL` is read-only; `PutObjectACL` is not covered. No operations beyond those listed in section 2, including `ListObjects` (V1), `ListObjectVersions`, `GetObjectMeta`, `UploadPartCopy`, `CleanRestoredObject`, `PutObjectACL`, symlink, tagging, or version-addressed requests.
- No automatic paginator, retry, concurrency, resumable transfer, automatic partitioning, or checksum policy. Listing operations expose their documented cursors; this table does not add an aggregate paginator.
- No specialized APIs: Vectors, Tables, AI VibeFlow, Resource pool QoS, LiveChannel, or OSS Agent.
- No OSS-HDFS. It is a separate access service, not an operation family of this REST SDK.
- No S3 compatibility semantics. This SDK targets the native OSS API.
- No claim of real-cloud verification. Live verification with credentials and costs is a separate decision for the user's own environment.

## 2. Current promised operations

The current scope has exactly the seventeen operations below. "Typed surface" means the operation provides typed request/response models for this slice, not raw XML passthrough. The first nine are the original v0.1.0 slice; seven were added on 2026-12-03 for ObjPort's browser operations; `GetObjectACL` was added read-only on 2026-12-04, and the existing `HeadObject`/`CopyObject` models gained exact metadata replay and a typed object-ACL option without adding an operation.

| Operation | REST request | Official category | Typed surface | Covered | Explicit boundary |
|---|---|---|---|---|---|
| [PutObject](https://help.aliyun.com/zh/oss/developer-reference/putobject) | `PUT /ObjectName` | Object / basic operations | request + response headers | Yes | Single PUT; the official per-request limit is 5 GB; larger objects require multipart. Models only fields used by this slice; does not promise all optional headers. |
| [HeadObject](https://help.aliyun.com/zh/oss/developer-reference/headobject) | `HEAD /ObjectName` | Object / basic operations | request + response headers | Yes | Metadata only, no body; models core response headers including raw and parsed `x-oss-restore`. `HeadObject::send_with_copy_metadata()` performs the same single HEAD request and returns the ordinary `HeadObjectResponse` (exact existing public shape) plus an optional exact snapshot of the writable standard headers (`Content-Type`, `Content-Language`, `Content-Encoding`, `Content-Disposition`, `Cache-Control`, `Expires`) and `x-oss-meta-*` values. The snapshot is `None` when not exactly replayable, including any response header outside the strict protocol/service allowlist or an ambiguous/unsupported server-side encryption observation (only plaintext, `AES256` without a key id, and `KMS` with one exact key id are supported). The gate also compares the raw header bytes with the ordinary parsed value and the COPY request value; a trimming-only match, control filtering, or parser-cap truncation makes the snapshot `None` instead of letting the copy use a different algorithm or key. Ordinary `send()` retains its existing shape. Does not promise all `x-oss-*` fields, version-related fields, or automatic preservation. |
| [CopyObject](https://help.aliyun.com/zh/oss/developer-reference/copyobject) | `PUT /DestObjectName` with `x-oss-copy-source` | Object / basic operations | request + response headers | Yes | Single object copy; excludes `UploadPartCopy`. Opt-in `preserve_metadata` sends `x-oss-metadata-directive: REPLACE` plus only the exact standard writable headers and `x-oss-meta-*` values from a `HeadObject::send_with_copy_metadata()` snapshot. A typed `object_acl` sends `default`, `private`, `public-read`, or `public-read-write`; `Unknown` is rejected locally before any request. Tags keep the documented default `Copy`; encryption is never inherited and stays explicit; a same-key never-versioned copy ignores source metadata regardless of the directive. Does not promise all condition options, tag options, or `UploadPartCopy`. |
| [InitiateMultipartUpload](https://help.aliyun.com/zh/oss/developer-reference/initiatemultipartupload) | `POST /ObjectName?uploads` | Object / multipart upload | request + response XML | Yes | Returns uploadId; does not promise all initialization options. |
| [UploadPart](https://help.aliyun.com/zh/oss/developer-reference/uploadpart) | `PUT /ObjectName?partNumber=...&uploadId=...` | Object / multipart upload | request + response headers | Yes | Caller explicitly provides partNumber/uploadId; official constraints are 1–10,000 parts and 100 KB–5 GB (last part excepted); no automatic splitting. |
| [ListParts](https://help.aliyun.com/zh/oss/developer-reference/listparts) | `GET /ObjectName?uploadId=...` | Object / multipart upload | request + response XML | Yes | Lists uploaded parts for the specified uploadId only; supports `max-parts`/`part-number-marker`; OSS recommends local records rather than rebuilding the part list from this response. |
| [CompleteMultipartUpload](https://help.aliyun.com/zh/oss/developer-reference/completemultipartupload) | `POST /ObjectName?uploadId=...` | Object / multipart upload | request + response XML | Yes | Caller provides the PartNumber + ETag list; does not promise server-side reordering, completion, or extra validation policy. |
| [AbortMultipartUpload](https://help.aliyun.com/zh/oss/developer-reference/abortmultipartupload) | `DELETE /ObjectName?uploadId=...` | Object / multipart upload | request + response headers | Yes | Cancels the specified uploadId only; does not clean up other incomplete multipart tasks. |
| [GetBucketVersioning](https://help.aliyun.com/zh/oss/developer-reference/getbucketversioning) | `GET /?versioning` | Bucket / versioning | request + response XML | Yes (read-only) | Read-only versioning status; a missing `Status` means the bucket has never enabled versioning; excludes `PutBucketVersioning`, `ListObjectVersions`, or object operations by versionId. |
| [ListBuckets](https://help.aliyun.com/zh/oss/developer-reference/listbuckets) | `GET /` | Service / discovery | request + response XML | Yes | Service-level read (canonical URI `/`); supports `prefix`/`marker`/`max-keys`; returns name, `Region`, `Location`, creation date, storage class, extranet endpoint. `ExtranetEndpoint` is reported only and is never routed to. |
| [ListObjectsV2](https://help.aliyun.com/zh/oss/developer-reference/listobjectsv2) | `GET /?list-type=2` | Bucket / data reads | request + response XML | Yes | Supports `prefix`, `delimiter`, `continuation-token` (exposed as `token`), `start-after`, and `max-keys`; always requests `encoding-type=url`; exposes both continuation cursors and `Contents.RestoreInfo`. Does not fetch owner/version fields or add an aggregate paginator. |
| [GetObject](https://help.aliyun.com/zh/oss/developer-reference/getobject) | `GET /ObjectName` | Object / basic operations | request + streamed response headers | Yes | Streams the success body without XML buffering; supports `Range` and `If-Match`; exposes ETag, CRC64, content length, and `Content-Range`. CRC64 is not recomputed locally. Error responses are read and classified before a stream is returned. |
| [DeleteObject](https://help.aliyun.com/zh/oss/developer-reference/deleteobject) | `DELETE /ObjectName` | Object / basic operations | request + response headers | Yes | Deletes one object; no `versionId` in this slice. Response exposes `x-oss-version-id` and `x-oss-delete-marker`. |
| [DeleteMultipleObjects](https://help.aliyun.com/zh/oss/developer-reference/deletemultipleobjects) | `POST /?delete` | Object / basic operations | request XML + response XML | Yes | 1-1000 keys; exact-body `Content-MD5`; quiet is caller-selected. Never infers success for a key OSS did not explicitly confirm; quiet blank body confirms only request acceptance. Confirmed and per-key error keys are retained exactly; per-key code/message are credential-scrubbed before exposure. |
| [RestoreObject](https://help.aliyun.com/zh/oss/developer-reference/restoreobject) | `POST /ObjectName?restore` | Object / basic operations | request XML + response headers | Yes | Validates days 1-365 only; class-specific limits (Archive 1-7, Cold/Deep Cold 1-365) remain caller policy. Optional typed tier maps to `JobParameters.Tier`. Outcomes: Started (202), AlreadyRestored (200), InProgress (409 `RestoreAlreadyInProgress`). Parsed `restore_info` is Restored only with `ongoing-request="false"` plus a well-formed expiry HTTP date; otherwise Unknown with the raw value retained. |
| [ListMultipartUploads](https://help.aliyun.com/zh/oss/developer-reference/listmultipartuploads) | `GET /?uploads` | Object / multipart upload | request + response XML | Yes | Supports `prefix`, `key-marker`, `upload-id-marker`, and `max-uploads`; exposes both `NextKeyMarker` and `NextUploadIdMarker`. A decoded `NextKeyMarker` is an opaque query cursor (for example `part%0Aname`), not a request path. No abort/cleanup policy. |
| [GetObjectACL](https://help.aliyun.com/zh/oss/developer-reference/getobjectacl) | `GET /ObjectName?acl` | Object / ACL | response XML | Yes (read-only) | Current version only; no `versionId` parameter. Requires the documented HTTP 200; any other 2xx is a decode error carrying the actual status. Exposes `Owner` and the single `Grant` as typed `ObjectAcl`. The documented values `default`, `private`, `public-read`, and `public-read-write` stay distinct; `default` means the object inherits the bucket ACL. An unrecognized `Grant` is `Unknown` with the exact trimmed text retained and is never coerced to `default`. A missing/duplicate `AccessControlList` or `Grant`, an empty or nested `Grant`, a wrong root, non-whitespace text or CDATA outside the root or stray text inside the document, or malformed XML is a decode error. Excludes `PutObjectACL`. |

### 2.1 Typed-model boundary

- Request and success responses use this SDK's own typed models; raw XML or arbitrary JSON is not the public primary interface.
- Only fields declared by the model documentation are in scope. Unmodeled response headers, XML elements, or request options are outside the contract, even if the service or official page exposes them.
- Optional response fields use optional types; missing values are not automatically defaulted. For example, a missing `GetBucketVersioning.Status` means "never enabled", not `Suspended`.
- `HeadObject::send_with_copy_metadata()` is exact-or-`None`: duplicate standard/`x-oss-meta-*` headers, non-UTF-8 or otherwise unsendable values, an empty metadata name, `x-oss-persistent-headers`, any response header outside the strict protocol/service allowlist, or an ambiguous/unsupported server-side encryption observation make it `None` (individual custom persistent headers are never echoed). Supported encryption observations are plaintext (absent), `AES256` without a key id, and `KMS` with one exact non-empty key id; an orphan key id, `AES256` with a key id, `KMS` without a key id, duplicate/empty/non-UTF-8 encryption headers, another algorithm, any `x-oss-server-side-data-encryption`, or a raw/parsed mismatch (trimming-only match, control filtering, parser-cap truncation, or a value not sendable unchanged) is `None`. Ordinary `send()` is unchanged. `CopyObject::preserve_metadata` replays only that allowlist and adds no HEAD observation, encryption, ACL, or tag value implicitly; its empty/case-duplicate user-metadata validation is replay-only. `ObjectAcl::Unknown` is never sent.
- `Content-Language` is included from the official standard-metadata list, but the REST `CopyObject`/`HeadObject` request/response tables do not list it separately. Loopback tests prove only that the SDK sends and signs it; acceptance by the service is not independently verified here.
- A `GetObjectACL` response never defaults a missing, duplicate, empty, or unrecognized `Grant`: malformed shapes, non-whitespace text/CDATA outside the root, a non-200 2xx status, or stray text are decode errors and an unrecognized value is `ObjectAcl::Unknown`, never `default`.
- The SDK provides no generic paginator; `ListParts`, `ListBuckets`, `ListObjectsV2`, and `ListMultipartUploads` expose their documented pagination parameters and cursors only.
- List response models never infer deletion success for an omitted key: `DeleteMultipleObjects` reports only keys OSS explicitly confirms. In quiet mode a blank success body confirms only that the batch was accepted.
- Error responses guarantee only the error model actually used by this slice; a complete OSS error-code enumeration is not promised. Known auth, signature, region, object-state, not-found, and timeout conditions are classified conservatively. A wrong-region `Endpoint` hint is retained only as a normalized bare hostname; reflected credential material (including case-normalized or percent-encoded forms) drops it, and the SDK never routes to the hint.
- The crate's rustdoc/tests are the source of truth for fields; this table neither copies official field tables nor implies field completeness.

## 3. Official REST taxonomy

The entries below are official operation-category starting points, used only as a future coverage map; they do not reproduce official documentation. The Current scope column describes the current slice only.

### 3.1 Layers

| Layer | Official entry | Contents | Current scope |
|---|---|---|---|
| Service | [Service operations](https://help.aliyun.com/zh/oss/developer-reference/service-operations/) | `ListBuckets` and other account-level discovery | `ListBuckets`; other discovery not covered |
| Region | [Region operations](https://help.aliyun.com/zh/oss/developer-reference/region-operations/) | `DescribeRegions` and other endpoint discovery | Not covered; region appears only in `ListBuckets` bucket data |
| Bucket data reads | [Bucket operations](https://help.aliyun.com/zh/oss/developer-reference/bucket-operations/) / [Basic operations](https://help.aliyun.com/zh/oss/developer-reference/basic-operations/) | `ListObjects`, `ListObjectsV2`, and other bucket-level listings | `ListObjectsV2`; V1 and other listings not covered |
| Bucket control plane | [Bucket operations](https://help.aliyun.com/zh/oss/developer-reference/bucket-operations/) | Create/delete Bucket and all configuration subfamilies | Only `GetBucketVersioning` (read-only); the rest are not covered |
| Object data plane | [Object operations](https://help.aliyun.com/zh/oss/developer-reference/object-operations/) | Upload, download, delete, copy, restore, multipart, ACL, symlink, tags | 14 of the current scope are Object operations; `GetObjectACL` is read-only, while ACL writes, symlink, tags, and other subresources are not covered |
| Specialized resource models | [API reference index](https://help.aliyun.com/zh/oss/developer-reference/api-reference/) | Vectors, Tables, AI VibeFlow, Resource pool QoS, LiveChannel, OSS Agent | Not covered |
| Non-REST / adjacent | [OSS-HDFS service](https://help.aliyun.com/zh/oss/user-guide/oss-hdfs/) | HDFS-semantics access service, not an OSS REST operation category | Not applicable |

### 3.2 Bucket control-plane families

All of the following are unimplemented except the read-only `GetBucketVersioning`. Grouping is an index only; the official pages are authoritative.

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
| Basic operations | [Basic operations](https://help.aliyun.com/zh/oss/developer-reference/basic-operations-1/) | `PutObject`, `GetObject`, `HeadObject`, `CopyObject`, `AppendObject`, `DeleteObject`, `DeleteMultipleObjects`, `RestoreObject`, `SelectObject`, and more | `PutObject`, `GetObject`, `HeadObject`, `CopyObject`, `DeleteObject`, `DeleteMultipleObjects`, `RestoreObject`; `AppendObject`, `SelectObject` not covered |
| Multipart upload | [Multipart upload](https://help.aliyun.com/zh/oss/developer-reference/multipart-upload-2/) | `InitiateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `ListMultipartUploads`, `ListParts` | All except `UploadPartCopy` |
| Object ACL | [PutObjectACL](https://help.aliyun.com/zh/oss/developer-reference/putobjectacl), [GetObjectACL](https://help.aliyun.com/zh/oss/developer-reference/getobjectacl) | Read/write object ACL | `GetObjectACL` read-only; `PutObjectACL` not covered |
| Symlinks | [PutSymlink](https://help.aliyun.com/zh/oss/developer-reference/putsymlink), [GetSymlink](https://help.aliyun.com/zh/oss/developer-reference/getsymlink) | Create/read symlinks | Not covered |
| Object tags | [PutObjectTagging](https://help.aliyun.com/zh/oss/developer-reference/putobjecttagging), [GetObjectTagging](https://help.aliyun.com/zh/oss/developer-reference/getobjecttagging), [DeleteObjectTagging](https://help.aliyun.com/zh/oss/developer-reference/deleteobjecttagging) | Add/get/delete object tags | Not covered |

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
| P1 | Download | `GetObjectMeta` (GetObject is covered) | [GetObjectMeta](https://help.aliyun.com/zh/oss/developer-reference/getobjectmeta) | Metadata-only read; `GetObject` streaming, Range, and conditional requests are covered. |
| P1 | Listing | `ListObjects` (legacy), `ListObjectVersions` (`ListObjectsV2` is covered) | [ListObjects](https://help.aliyun.com/zh/oss/developer-reference/listobjects), [ListObjectVersions](https://help.aliyun.com/zh/oss/developer-reference/listobjectversions) | V2 traversal is covered; V1 compatibility and version listing remain. |
| P1 | Deletion | Versioned delete semantics (`DeleteObject`/`DeleteMultipleObjects` are covered) | [DeleteObject](https://help.aliyun.com/zh/oss/developer-reference/deleteobject), [DeleteMultipleObjects](https://help.aliyun.com/zh/oss/developer-reference/deletemultipleobjects) | No `versionId`; delete markers are reported but version addressing is not modeled. |
| P1 | Restore | `CleanRestoredObject` (`RestoreObject` and parsed restore state are covered) | [CleanRestoredObject](https://help.aliyun.com/zh/oss/developer-reference/cleanrestoredobject) | Archive/Cold read loop is covered up to restore state; cleanup of restored copies remains. |
| P1 | Multipart gaps | `UploadPartCopy` (`ListMultipartUploads` is covered) | [UploadPartCopy](https://help.aliyun.com/zh/oss/developer-reference/uploadpartcopy) | Server-side copy of large parts remains; incomplete-upload discovery is covered. |
| P2 | Bucket discovery | `DescribeRegions`, `GetBucketInfo`, `GetBucketLocation`, `GetBucketStat` (`ListBuckets` is covered) | [DescribeRegions](https://help.aliyun.com/zh/oss/developer-reference/describeregions), [GetBucketInfo](https://help.aliyun.com/zh/oss/developer-reference/getbucketinfo), [GetBucketLocation](https://help.aliyun.com/zh/oss/developer-reference/getbucketlocation), [GetBucketStat](https://help.aliyun.com/zh/oss/developer-reference/getbucketstat) | Still read-only; endpoint, location, and capacity diagnostics remain. |
| P2 | Object subresources | ACL, symlinks, object tags | See 3.3 | Read-only `GetObjectACL` is covered; `PutObjectACL`, symlinks, and object tags remain. Add incrementally as actual use requires. |
| P2 | Version addressing | `versionId` on Get/Head/Delete/List | [Versioning](https://help.aliyun.com/zh/oss/developer-reference/versioning-1/) | Read-only versioning state is not enough; versioned object semantics need confirmation. |
| P3 | Bucket control plane | ACL, Lifecycle, CORS, Logging, Replication, etc. | See 3.2 | Large and outside ObjPort's current path; unscheduled by default. |

## 5. Phased roadmap

Phases are work splits, not date commitments; each phase can shrink independently, and later phases are decided by the user in separate sessions. Before each phase exits: operations/fields are updated per the rules above, official links are traceable, V4 signature tests pass, and typed request/response tests pass. Real cloud calls are not required.

| Phase | Scope | Goal | Exit criteria | Explicitly not doing |
|---|---|---|---|---|
| v0.1.0 (done) | The first nine operations in section 2 | Close ObjPort's original slice | All nine rows have typed models and tests; V4 and request/response fixture tests are reproducible | Other Object operations, control-plane writes, specialized families |
| Task 1 (done 2026-12-03) | `GetObject`, `ListObjectsV2`, `DeleteObject`, `DeleteMultipleObjects`, `RestoreObject`, `ListMultipartUploads`, `ListBuckets` | Close the browser read/delete/restore loop | Exact signed request tests, streamed/truncated read tests, empty/truncated page tests, delete MD5/quiet/per-key tests, restore outcomes, parsed restore state, and error classification tests pass; no live-cloud call | `GetObjectMeta`, legacy `ListObjects`, `ListObjectVersions`, `UploadPartCopy`, `CleanRestoredObject`, version addressing, control-plane writes |
| ACL read (done 2026-12-04) | `GetObjectACL` | Read-only object ACL inspection for ObjPort | Exact signed `?acl` request; documented HTTP 200 required; `default`/`private`/`public-read`/`public-read-write` stay distinct; unknown `Grant` retained as `Unknown`; malformed documents, including outer text/CDATA, are decode errors with the actual status; `RequestId`/`EC` retained; no live-cloud call | `PutObjectACL`, bucket ACL, versionId |
| Copy metadata replay (SDK follow-up, loopback-tested 2026-12-04) | `HeadObject::send_with_copy_metadata` + `CopyObject` REPLACE metadata + typed object ACL | Let ObjPort preserve writable source metadata on a same-key class-change copy and set ACL explicitly | Exact signed HEAD-to-COPY round trip; `HeadObjectResponse` shape unchanged; all six standard writable headers plus `x-oss-meta-*`; `None` for `x-oss-persistent-headers`/individual custom headers/duplicate/non-UTF-8; `None` for ambiguous/unsupported encryption (orphan SSE key id, `AES256` with a key id, `KMS` without a key id, duplicate/empty/non-UTF-8 encryption headers, another algorithm, any `x-oss-server-side-data-encryption`, and any raw/parsed mismatch such as trimming-only, control-filtered, or parser-cap-truncated values) while plaintext/`AES256`-no-key/exact-key-id `KMS` stay replayable and ordinary `send()` is unchanged; replay-only empty/case-duplicate rejection; `ObjectAcl::Unknown` rejected before the request; plain-copy defaults unchanged; no live-cloud call | New OSS operation, `UploadPartCopy`, `PutObjectAcl`, tag options, automatic SSE/ACL/tag preservation |
| v0.2 | `GetObjectMeta`, `ListObjects`, `ListObjectVersions` | Fill read/traversal compatibility gaps | Pagination/version listing behavior and empty results are tested; no forced caching of whole objects | Deletion/restore changes, part copy |
| v0.3 | `CleanRestoredObject`, `UploadPartCopy` | Close the remaining restore/part-copy loop | Restore cleanup and part-copy boundaries are tested | Bucket configuration writes |
| v0.4 | `DescribeRegions`, `GetBucketInfo`, `GetBucketLocation`, `GetBucketStat`; `versionId` parameters | Read-only diagnostics and version addressing | Runs with read-only permissions; versioned Get/Head/Delete behavior is tested | Control-plane writes such as `PutBucketVersioning` |
| v0.5 | Bucket configuration reads; writes only after explicit demand | Extend read-only diagnostics to configuration | Each family gets its own scope, models, and tests; no "all-in-one" claims | Full control plane, all optional fields |
| Specialized track | Vectors, Tables, AI VibeFlow, QoS, LiveChannel, OSS Agent | Independent resource/protocol models | Independent design, entry points, and tests; not mixed into the core object table | Automatic inclusion in the core SDK |
| Non-REST track | OSS-HDFS | Independent access service | Separate product decision | Counting toward this REST SDK's coverage |

## 6. Status terms and maintenance

- `Covered` — explicitly promised by this slice; not proof of complete implementation.
- `Not covered` — the repository currently has no corresponding public API/typed model, or only scattered internal code.
- `Yes (read-only)` — read only; no same-family write.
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
| ListObjectsV2 | https://help.aliyun.com/zh/oss/developer-reference/listobjectsv2 |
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
