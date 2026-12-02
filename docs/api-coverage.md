# OSS Rust SDK API Coverage

**Repository:** `oss-native-sdk` (standalone crate)  
**Status:** v0.1.0 scope contract; documentation reviewed 2026-12-02  
**Target API:** Alibaba Cloud OSS REST API (China site); async Rust; native V4 signing (`OSS4-HMAC-SHA256`)  
**Boundary:** This document records official documentation and scope decisions only. It used no cloud credentials, made no OSS request, and incurred no charges. It does not modify the ObjPort application, other repositories, or `.git`.  
**Framing:** This table defines what is promised, not proof that the full API is implemented. v0.1.0 serves only ObjPort's current slice; everything else is a backlog for later sessions, not a schedule.

> Note: this review confirmed that Alibaba Cloud publishes an official Rust V2 preview repository, [alibabacloud-oss-rust-sdk-v2](https://github.com/aliyun/alibabacloud-oss-rust-sdk-v2), with the crates.io package `alibabacloud-oss-sdk-rust-v2-api-model` (`0.1.0-delta.1`). It is not a dependency of this slice; this document does not define its API or expand on it further. It is a reference for the official direction only.

## 1. Scope rules

### 1.1 What counts as v0.1.0 coverage

An operation is covered by v0.1.0 only if all of the following hold:

1. It is explicitly listed in the v0.1.0 rows of this table.
2. It has a public async API, and its request and response use this SDK's own typed models.
3. Its request uses native V4 signing.
4. The "Explicit boundary" column and the fields declared by the model documentation form the promised scope.
5. Its official operation page link is traceable.

Consequently:

- An unlisted operation is not covered, even if its REST path is similar or it belongs to the same official category.
- Coverage is **operation-level, not field-level**. Modeling one field does not mean other optional request headers, response headers, or XML elements are modeled.
- `GetBucketVersioning` is the only control-plane read in v0.1.0; it does not mean control-plane write support has started.
- This table does not issue conclusions such as "full OSS", "all APIs", or "all optional fields".

### 1.2 Explicitly not promised

- No promise of all REST operations, all request headers, response headers, XML elements, or error codes.
- No control plane other than `GetBucketVersioning`, including basic Bucket CRUD, ACL, Policy, Lifecycle, CORS, Logging, Replication, Inventory, Website, Tags, Encryption, WORM, AccessPoint, and similar families.
- No download, listing, deletion, restore, version addressing, or other operations not yet listed in v0.1.0.
- No specialized APIs: Vectors, Tables, AI VibeFlow, Resource pool QoS, LiveChannel, or OSS Agent.
- No OSS-HDFS. It is a separate access service, not an operation family of this REST SDK.
- No S3 compatibility semantics. This SDK targets the native OSS API.
- No retry, concurrency, resumable transfer, automatic partitioning, or checksum policy. Even if added later, this table does not expand operation or field coverage.
- No claim of real-cloud verification. Live verification with credentials and costs is a separate decision for the user's own environment.

## 2. v0.1.0 promised operations

v0.1.0 has exactly the nine operations below. "Typed surface" means the operation provides typed request/response models for this slice, not raw XML passthrough.

| Operation | REST request | Official category | Typed surface | v0.1.0 | Explicit boundary |
|---|---|---|---|---|---|
| [PutObject](https://help.aliyun.com/zh/oss/developer-reference/putobject) | `PUT /ObjectName` | Object / basic operations | request + response headers | Yes | Single PUT; the official per-request limit is 5 GB; larger objects require multipart. Models only fields used by this slice; does not promise all optional headers. |
| [HeadObject](https://help.aliyun.com/zh/oss/developer-reference/headobject) | `HEAD /ObjectName` | Object / basic operations | request + response headers | Yes | Metadata only, no body; models core response headers; does not promise all `x-oss-*` fields or version-related fields. |
| [CopyObject](https://help.aliyun.com/zh/oss/developer-reference/copyobject) | `PUT /DestObjectName` with `x-oss-copy-source` | Object / basic operations | request + response headers | Yes | Single object copy; excludes `UploadPartCopy`; does not promise all condition, encryption, or metadata options. |
| [InitiateMultipartUpload](https://help.aliyun.com/zh/oss/developer-reference/initiatemultipartupload) | `POST /ObjectName?uploads` | Object / multipart upload | request + response XML | Yes | Returns uploadId; does not promise all initialization options. |
| [UploadPart](https://help.aliyun.com/zh/oss/developer-reference/uploadpart) | `PUT /ObjectName?partNumber=...&uploadId=...` | Object / multipart upload | request + response headers | Yes | Caller explicitly provides partNumber/uploadId; official constraints are 1–10,000 parts and 100 KB–5 GB (last part excepted); no automatic splitting. |
| [ListParts](https://help.aliyun.com/zh/oss/developer-reference/listparts) | `GET /ObjectName?uploadId=...` | Object / multipart upload | request + response XML | Yes | Lists uploaded parts for the specified uploadId only; supports `max-parts`/`part-number-marker`; OSS recommends local records rather than rebuilding the part list from this response. |
| [CompleteMultipartUpload](https://help.aliyun.com/zh/oss/developer-reference/completemultipartupload) | `POST /ObjectName?uploadId=...` | Object / multipart upload | request + response XML | Yes | Caller provides the PartNumber + ETag list; does not promise server-side reordering, completion, or extra validation policy. |
| [AbortMultipartUpload](https://help.aliyun.com/zh/oss/developer-reference/abortmultipartupload) | `DELETE /ObjectName?uploadId=...` | Object / multipart upload | request + response headers | Yes | Cancels the specified uploadId only; does not clean up other incomplete multipart tasks. |
| [GetBucketVersioning](https://help.aliyun.com/zh/oss/developer-reference/getbucketversioning) | `GET /?versioning` | Bucket / versioning | request + response XML | Yes (read-only) | Read-only versioning status; a missing `Status` means the bucket has never enabled versioning; excludes `PutBucketVersioning`, `ListObjectVersions`, or object operations by versionId. |

### 2.1 Typed-model boundary

- v0.1.0 requests and success responses use this SDK's own typed models; raw XML or arbitrary JSON is not the public primary interface.
- Only fields declared by the model documentation are in scope. Unmodeled response headers, XML elements, or request options are outside the v0.1.0 contract, even if the service or official page exposes them.
- Optional response fields use optional types; missing values are not automatically defaulted. For example, a missing `GetBucketVersioning.Status` means "never enabled", not `Suspended`.
- v0.1.0 provides no generic paginator; only `ListParts` exposes its pagination parameters.
- Error responses guarantee only the error model actually used by this slice; a complete OSS error-code enumeration is not promised.
- The crate's rustdoc/tests are the source of truth for fields; this table neither copies official field tables nor implies field completeness.

## 3. Official REST taxonomy

The entries below are official operation-category starting points, used only as a future coverage map; they do not reproduce official documentation. The v0.1.0 column describes v0.1.0 only.

### 3.1 Layers

| Layer | Official entry | Contents | v0.1.0 |
|---|---|---|---|
| Service | [Service operations](https://help.aliyun.com/zh/oss/developer-reference/service-operations/) | `ListBuckets` and other account-level discovery | Not covered |
| Region | [Region operations](https://help.aliyun.com/zh/oss/developer-reference/region-operations/) | `DescribeRegions` and other endpoint discovery | Not covered |
| Bucket data reads | [Bucket operations](https://help.aliyun.com/zh/oss/developer-reference/bucket-operations/) / [Basic operations](https://help.aliyun.com/zh/oss/developer-reference/basic-operations/) | `ListObjects`, `ListObjectsV2`, and other bucket-level listings | Not covered |
| Bucket control plane | [Bucket operations](https://help.aliyun.com/zh/oss/developer-reference/bucket-operations/) | Create/delete Bucket and all configuration subfamilies | Only `GetBucketVersioning` (read-only); the rest are not covered |
| Object data plane | [Object operations](https://help.aliyun.com/zh/oss/developer-reference/object-operations/) | Upload, download, delete, copy, restore, multipart, ACL, symlink, tags | Only the 8 Object operations among the 9 promised operations |
| Specialized resource models | [API reference index](https://help.aliyun.com/zh/oss/developer-reference/api-reference/) | Vectors, Tables, AI VibeFlow, Resource pool QoS, LiveChannel, OSS Agent | Not covered |
| Non-REST / adjacent | [OSS-HDFS service](https://help.aliyun.com/zh/oss/user-guide/oss-hdfs/) | HDFS-semantics access service, not an OSS REST operation category | Not applicable |

### 3.2 Bucket control-plane families

All of the following are unimplemented except the read-only `GetBucketVersioning`. Grouping is an index only; the official pages are authoritative.

| Group | Official entry | Includes (examples) |
|---|---|---|
| Basics and bucket lifecycle | [Basic operations](https://help.aliyun.com/zh/oss/developer-reference/basic-operations/) | `PutBucket`, `DeleteBucket`, `GetBucketInfo`, `GetBucketLocation`, `GetBucketStat` |
| Permissions and access | [ACL](https://help.aliyun.com/zh/oss/developer-reference/acl/), [Policy](https://help.aliyun.com/zh/oss/developer-reference/authorization-policy/), [BlockAccess](https://help.aliyun.com/zh/oss/developer-reference/bllock-public-access-api/), [RequestPayment](https://help.aliyun.com/zh/oss/developer-reference/pay-by-requester/) | Bucket ACL, bucket policy, block public access, requester pays |
| Versioning | [Versioning](https://help.aliyun.com/zh/oss/developer-reference/versioning-1/) | `PutBucketVersioning`, `GetBucketVersioning`, `ListObjectVersions`; v0.1.0 is read-only |
| Lifecycle and replication | [Lifecycle](https://help.aliyun.com/zh/oss/developer-reference/lifecycle-2/), [Replication](https://help.aliyun.com/zh/oss/developer-reference/replication/) | Lifecycle rules, cross-region replication and RTC |
| Assets and audit | [Inventory](https://help.aliyun.com/zh/oss/developer-reference/inventory-1/), [Logging](https://help.aliyun.com/zh/oss/developer-reference/logging-3/), [AccessMonitor](https://help.aliyun.com/zh/oss/developer-reference/access-tracking/), [Data Indexing](https://help.aliyun.com/zh/oss/developer-reference/data-indexing/) | Inventory, access logs, access tracking, metadata indexing |
| Hosting and domains | [Website](https://help.aliyun.com/zh/oss/developer-reference/static-websites/), [CORS](https://help.aliyun.com/zh/oss/developer-reference/cors-2/), [Referer](https://help.aliyun.com/zh/oss/developer-reference/hotlink-protection-2/), [CNAME](https://help.aliyun.com/zh/oss/developer-reference/cname/), [TLS](https://help.aliyun.com/zh/oss/developer-reference/transport-layer-security/) | Static websites, CORS, hotlink protection, custom domains, TLS |
| Content and metadata | [Tags](https://help.aliyun.com/zh/oss/developer-reference/tagging/), [Encryption](https://help.aliyun.com/zh/oss/developer-reference/encryption/), [Image Style](https://help.aliyun.com/zh/oss/developer-reference/image-style/) | Bucket tags, encryption rules, image styles |
| Storage and redundancy | [TransferAcceleration](https://help.aliyun.com/zh/oss/developer-reference/transfer-acceleration-4/), [RedundancyTransition](https://help.aliyun.com/zh/oss/developer-reference/redundancy-transition/), [ArchiveDirectRead](https://help.aliyun.com/zh/oss/developer-reference/archivedirect-reading/), [WORM](https://help.aliyun.com/zh/oss/developer-reference/retention-policy/) | Transfer acceleration, redundancy transition, archive direct read, compliance retention |
| Access and protection | [AccessPoint](https://help.aliyun.com/zh/oss/developer-reference/access-point-accessspoint/), [Object FC AccessPoint](https://help.aliyun.com/zh/oss/developer-reference/object-fc-access-point/), [Anti-DDoS](https://help.aliyun.com/zh/oss/developer-reference/anti-ddos-pro/), [Resource Group](https://help.aliyun.com/zh/oss/developer-reference/resource-groups/) | Access points, object FC access points, Anti-DDoS, resource groups |

### 3.3 Object data-plane families

| Group | Official entry | Includes (examples) | v0.1.0 |
|---|---|---|---|
| Basic operations | [Basic operations](https://help.aliyun.com/zh/oss/developer-reference/basic-operations-1/) | `PutObject`, `GetObject`, `HeadObject`, `CopyObject`, `AppendObject`, `DeleteObject`, `DeleteMultipleObjects`, `RestoreObject`, `SelectObject`, and more | Only `PutObject`, `HeadObject`, `CopyObject` |
| Multipart upload | [Multipart upload](https://help.aliyun.com/zh/oss/developer-reference/multipart-upload-2/) | `InitiateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `ListMultipartUploads`, `ListParts` | 5; missing `UploadPartCopy`, `ListMultipartUploads` |
| Object ACL | [PutObjectACL](https://help.aliyun.com/zh/oss/developer-reference/putobjectacl), [GetObjectACL](https://help.aliyun.com/zh/oss/developer-reference/getobjectacl) | Read/write object ACL | Not covered |
| Symlinks | [PutSymlink](https://help.aliyun.com/zh/oss/developer-reference/putsymlink), [GetSymlink](https://help.aliyun.com/zh/oss/developer-reference/getsymlink) | Create/read symlinks | Not covered |
| Object tags | [PutObjectTagging](https://help.aliyun.com/zh/oss/developer-reference/putobjecttagging), [GetObjectTagging](https://help.aliyun.com/zh/oss/developer-reference/getobjecttagging), [DeleteObjectTagging](https://help.aliyun.com/zh/oss/developer-reference/deleteobjecttagging) | Add/get/delete object tags | Not covered |

### 3.4 Specialized and adjacent APIs

These are specialized families with their own official entry points. They are not part of v0.1.0 core object coverage and do not automatically enter the core roadmap.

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

Sorted by whether the object lifecycle becomes closed, not by operation count. Everything except v0.1.0 is **not covered**; these are only candidates for the next batches.

| Priority | Family | Key operations | Official entry | Gap |
|---|---|---|---|---|
| P1 | Download | `GetObject`, `GetObjectMeta` | [GetObject](https://help.aliyun.com/zh/oss/developer-reference/getobject), [GetObjectMeta](https://help.aliyun.com/zh/oss/developer-reference/getobjectmeta) | No read path; needs streaming responses, Range, and conditional requests. |
| P1 | Listing | `ListObjectsV2`, `ListObjects` (legacy), `ListObjectVersions` | [ListObjectsV2](https://help.aliyun.com/zh/oss/developer-reference/listobjectsv2), [ListObjects](https://help.aliyun.com/zh/oss/developer-reference/listobjects), [ListObjectVersions](https://help.aliyun.com/zh/oss/developer-reference/listobjectversions) | No object discovery/traversal; V2 first, V1 for compatibility only. |
| P1 | Deletion | `DeleteObject`, `DeleteMultipleObjects` | [DeleteObject](https://help.aliyun.com/zh/oss/developer-reference/deleteobject), [DeleteMultipleObjects](https://help.aliyun.com/zh/oss/developer-reference/deletemultipleobjects) | No cleanup path; must handle versioned delete markers and per-item batch results. |
| P1 | Restore | `RestoreObject`, `CleanRestoredObject` | [RestoreObject](https://help.aliyun.com/zh/oss/developer-reference/restoreobject), [CleanRestoredObject](https://help.aliyun.com/zh/oss/developer-reference/cleanrestoredobject) | Archive/Cold Archive read loop missing; restore state must enter the `HeadObject` model. |
| P1 | Multipart gaps | `UploadPartCopy`, `ListMultipartUploads` | [UploadPartCopy](https://help.aliyun.com/zh/oss/developer-reference/uploadpartcopy), [ListMultipartUploads](https://help.aliyun.com/zh/oss/developer-reference/listmultipartuploads) | Server-side copy of large objects and discovery of incomplete uploads missing. |
| P2 | Bucket discovery | `ListBuckets`, `DescribeRegions`, `GetBucketInfo`, `GetBucketLocation`, `GetBucketStat` | [ListBuckets](https://help.aliyun.com/zh/oss/developer-reference/listbuckets), [DescribeRegions](https://help.aliyun.com/zh/oss/developer-reference/describeregions), [GetBucketInfo](https://help.aliyun.com/zh/oss/developer-reference/getbucketinfo), [GetBucketLocation](https://help.aliyun.com/zh/oss/developer-reference/getbucketlocation), [GetBucketStat](https://help.aliyun.com/zh/oss/developer-reference/getbucketstat) | Still read-only; covers endpoint, location, and capacity diagnostics. |
| P2 | Object subresources | ACL, symlinks, object tags | See 3.3 | Add incrementally as actual use requires. |
| P2 | Version addressing | `versionId` on Get/Head/Delete/List | [Versioning](https://help.aliyun.com/zh/oss/developer-reference/versioning-1/) | Read-only versioning state is not enough; versioned object semantics need confirmation. |
| P3 | Bucket control plane | ACL, Lifecycle, CORS, Logging, Replication, etc. | See 3.2 | Large and outside ObjPort's current path; unscheduled by default. |

## 5. Phased roadmap

Phases are work splits, not date commitments; each phase can shrink independently, and later phases are decided by the user in separate sessions. Before each phase exits: operations/fields are updated per the rules above, official links are traceable, V4 signature tests pass, and typed request/response tests pass. Real cloud calls are not required.

| Phase | Scope | Goal | Exit criteria | Explicitly not doing |
|---|---|---|---|---|
| v0.1.0 (current) | The nine operations in section 2 | Close ObjPort's current slice | All nine rows have typed models and tests; V4 and request/response fixture tests are reproducible | Other Object operations, control-plane writes, specialized families |
| v0.2 | `GetObject`, `GetObjectMeta`, `ListObjectsV2`, `ListObjectVersions`, `ListMultipartUploads` | Establish the read path and traversal | Streaming/segmented reads, pagination tokens, empty results, and truncation behavior are tested; no forced caching of whole objects | Deletion, restore, part copy |
| v0.3 | `DeleteObject`, `DeleteMultipleObjects`, `RestoreObject`, `CleanRestoredObject`, `UploadPartCopy` | Close the delete/restore/part-copy loop | Versioned delete markers, per-item batch results, restore state, and part-copy boundaries are tested | Bucket configuration writes |
| v0.4 | `ListBuckets`, `DescribeRegions`, `GetBucketInfo`, `GetBucketLocation`, `GetBucketStat`; `versionId` parameters | Read-only diagnostics and version addressing | Runs with read-only permissions; versioned Get/Head/Delete behavior is tested | Control-plane writes such as `PutBucketVersioning` |
| v0.5 | Bucket configuration reads; writes only after explicit demand | Extend read-only diagnostics to configuration | Each family gets its own scope, models, and tests; no "all-in-one" claims | Full control plane, all optional fields |
| Specialized track | Vectors, Tables, AI VibeFlow, QoS, LiveChannel, OSS Agent | Independent resource/protocol models | Independent design, entry points, and tests; not mixed into the core object table | Automatic inclusion in the core SDK |
| Non-REST track | OSS-HDFS | Independent access service | Separate product decision | Counting toward this REST SDK's coverage |

## 6. Status terms and maintenance

- `v0.1.0` — explicitly promised by this slice; not proof of complete implementation.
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

All entries below are Alibaba Cloud official pages or official repositories accessed on 2026-12-02. They are linked only, not reproduced in full.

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
| OSS Vectors | https://help.aliyun.com/zh/oss/developer-reference/apis-for-operations-on-vector-buckets/ |
| OSS Tables | https://help.aliyun.com/zh/oss/developer-reference/tablebucket-api/ |
| AI VibeFlow | https://help.aliyun.com/zh/oss/developer-reference/ai-vibeflow-operation/ |
| Resource pool QoS | https://help.aliyun.com/zh/oss/developer-reference/resource-pool-qos-operations/ |
| LiveChannel | https://help.aliyun.com/zh/oss/developer-reference/livechannel-operations/ |
| OSS Agent | https://help.aliyun.com/zh/oss/developer-reference/oss-agent-api-operations/ |
| OSS-HDFS | https://help.aliyun.com/zh/oss/user-guide/oss-hdfs/ |
| OSS and Amazon S3 compatibility | https://help.aliyun.com/zh/oss/developer-reference/compatibility-with-amazon-s3-1/ |
| Official Rust V2 preview repository | https://github.com/aliyun/alibabacloud-oss-rust-sdk-v2 |
