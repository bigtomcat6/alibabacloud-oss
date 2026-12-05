# Official SDK parity baseline: Go OSS V2 v1.6.2

**Status:** operation-level reference baseline, not a coverage promise.
**Reference pin:** [`aliyun/alibabacloud-oss-go-sdk-v2` v1.6.2](https://github.com/aliyun/alibabacloud-oss-go-sdk-v2/tree/v1.6.2),
commit [`451e264d7699a0b986b79ded91b34d22d4238e6a`](https://github.com/aliyun/alibabacloud-oss-go-sdk-v2/tree/451e264d7699a0b986b79ded91b34d22d4238e6a)
(published 2026-12-01; [pkg.go.dev](https://pkg.go.dev/github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss@v1.6.2)).
**Local baseline snapshot:** native crate `oss-native-sdk` 0.2.0 on the
`release/sdk-0.2.0` branch (`docs/api-coverage.md` at the same date): 58 typed
operations. The integration is committed on that release branch; it is not
published or tagged.
**Boundary:** no credentials, no OSS request, no cloud traffic, no dependency or
application change. Official pages and the pinned Go source were read only. The
separate `s3-compat/` crate is described in §4 but is not part of this crate's
dependency graph.

## 1. What is counted

The denominator is every public Go method in `oss/**` with the native network
operation shape:

```go
func (c *SomeClient) Operation(ctx context.Context, request *SomeRequest,
    optFns ...func(*Options)) (*SomeResult, error)
```

One method on one client is one wrapper. This includes the specialized
`oss/dataprocess`, `oss/tables`, `oss/vectors`, and `oss/agentic` packages.
It excludes helper-only methods: `With*` options and config, constructors,
paginators, `Presign`, `InvokeOperation`, transfer managers (`Uploader`,
`Downloader`, `Copier`), file-like helpers (`AppendFile`, `OpenFile`,
`PutObjectFromFile`, `GetObjectToFile*`), `IsBucketExist`, `IsObjectExist`,
marshal/unmarshal helpers, and signature/credential/retry utilities. Those are
tooling surfaces, not operation parity.

The counts below were produced from the v1.6.2 tag archive with:

```sh
pat='^func \(c \*[A-Za-z]*Client\) [A-Za-z0-9]+\(ctx context\.Context, request \*[A-Za-z0-9]+, optFns \.\.\.func\(\*(oss\.)?Options\)\) \(\*[A-Za-z0-9]+, error\)'
find oss -name '*.go' ! -name '*_test.go' -print0 | xargs -0 grep -hE "$pat" | wc -l
# total: 258
for d in oss oss/dataprocess oss/tables oss/vectors oss/agentic; do
  find "$d" -maxdepth 1 -name '*.go' ! -name '*_test.go' -print0 |
    xargs -0 grep -hE "$pat" | wc -l
done
# 162, 23, 30, 21, 22
```

| Package / surface | Wrappers | Role in this document |
|---|---:|---|
| `oss` (core native OSS) | 162 | main parity denominator |
| `oss/dataprocess` | 23 | adjacent data-processing/MetaQuery surface |
| `oss/tables` | 30 | adjacent OSS Tables surface |
| `oss/vectors` | 21 | adjacent OSS Vectors surface |
| `oss/agentic` | 22 | adjacent Agentic Bucket surface |
| **Total wrappers** | **258** | includes all adjacent surfaces explicitly |

Two wrappers with the same operation name on different clients are counted
separately (for example `PutBucketPolicy` on the core and Vectors clients, and
the MetaQuery wrappers in core and `dataprocess`). A wrapper's presence is not
proof that the operation is generally available in every region, nor that every
REST field is implemented. `DoDataPipeLineAction` and `DoMetaQueryAction` are
generic action wrappers: one wrapper can carry several action values.

Families called out in OSS documentation but absent from this tag's public
operation list are not silently added: [Resource pool QoS](https://help.aliyun.com/zh/oss/developer-reference/resource-pool-qos-operations/),
[LiveChannel](https://help.aliyun.com/zh/oss/developer-reference/livechannel-operations/),
the [OSS Agent](https://help.aliyun.com/zh/oss/developer-reference/oss-agent-api-operations/)
natural-language API, and [OSS-HDFS](https://help.aliyun.com/zh/oss/user-guide/oss-hdfs/)
have no matching v1.6.2 client wrappers. `oss/agentic` is **Agentic Bucket**, a
different API from OSS Agent. They remain separate gaps outside the 258.

## 2. Native OSS core: 162 wrappers

### 2.1 Typed baseline

The `oss-native-sdk` 0.2.0 release baseline contains **58 typed operations**: 28
in the existing object/service table (26 Object-family plus `ListBuckets` and
`GetBucketVersioning`) and 30 bucket/region management operations. All 58 are
integrated and wire-tested: object/service tests are in `tests/loopback.rs`,
bucket/region tests in `tests/bucket.rs`, and
both suites were re-run on 2026-12-05 (`126` loopback, `22` bucket, `55` unit,
and `1` doc test, all passing) on this release branch.

In this document `T` means typed, integrated, and wire-tested in this working
tree; an unmarked name is a gap. Every `T` here also has a wire test, so the
separate `W` marker is not needed.

| Group | Count | Rust methods / Go operations |
|---|---:|---|
| Service and region | 2 | `list_buckets`/`ListBuckets`, `describe_regions`/`DescribeRegions` |
| Bucket basics and discovery | 5 | `create_bucket`/`PutBucket`, `delete_bucket`/`DeleteBucket`, `get_bucket_info`/`GetBucketInfo`, `get_bucket_location`/`GetBucketLocation`, `get_bucket_stat`/`GetBucketStat` |
| Bucket listings | 2 | `list_objects`/`ListObjects`, `list_objects_v2`/`ListObjectsV2` |
| Bucket ACL | 2 | `get_bucket_acl`/`GetBucketAcl`, `put_bucket_acl`/`PutBucketAcl` |
| Bucket versioning | 3 | `get_bucket_versioning`/`GetBucketVersioning`, `put_bucket_versioning`/`PutBucketVersioning`, `list_object_versions`/`ListObjectVersions` |
| Bucket CORS | 3 | `get_bucket_cors`, `put_bucket_cors`, `delete_bucket_cors` (`OptionObject` remains a gap) |
| Bucket encryption | 3 | `get_bucket_encryption`, `put_bucket_encryption`, `delete_bucket_encryption` |
| Bucket lifecycle | 3 | `get_bucket_lifecycle`, `put_bucket_lifecycle`, `delete_bucket_lifecycle` |
| Bucket logging | 3 | `get_bucket_logging`, `put_bucket_logging`, `delete_bucket_logging` (custom log fields remain gaps) |
| Bucket policy | 3 | `get_bucket_policy`, `put_bucket_policy`, `delete_bucket_policy` (`GetBucketPolicyStatus` remains a gap) |
| Bucket public access block | 3 | `get_bucket_public_access_block`, `put_bucket_public_access_block`, `delete_bucket_public_access_block` |
| Bucket tags | 3 | `get_bucket_tags`, `put_bucket_tags`, `delete_bucket_tags` |
| Object basic read/write/delete/restore | 9 | `put_object`, `get_object`, `copy_object`, `delete_object`, `delete_multiple_objects`, `head_object`, `get_object_meta`, `restore_object`, `clean_restored_object` (`AppendObject`/`SealAppendObject` remain gaps) |
| Object ACL | 2 | `get_object_acl`, `put_object_acl` |
| Multipart upload | 7 | all seven wrappers including `upload_part_copy` |
| Symlink | 2 | `get_symlink`, `put_symlink` |
| Object tags | 3 | `get_object_tagging`, `put_object_tagging`, `delete_object_tagging` |

Totals: **58 typed and wire-tested**, **104 gaps** in the core surface.
That is 58/162 core wrappers (35.8%) and 58/258 all wrappers (22.5%); these are
wrapper ratios, not field or behavior coverage. No full-parity claim is made.
Every operation has an exhaustive `Operation` variant; the 30 new bucket/region
variants are also in its `as_str` and `may_mutate` matches (18 mutating, 12
read-only).

To mark another gap typed or wire, add the operation to the Rust surface and its
exact loopback test. Use `rg -n '<snake_case>' src tests`; do not mark it until
the test is integrated and run.

### 2.2 Core operation inventory

Family names follow the official REST taxonomy: [service](https://help.aliyun.com/zh/oss/developer-reference/service-operations/),
[region](https://help.aliyun.com/zh/oss/developer-reference/region-operations/),
[bucket](https://help.aliyun.com/zh/oss/developer-reference/bucket-operations/),
[object](https://help.aliyun.com/zh/oss/developer-reference/object-operations/),
[API overview](https://help.aliyun.com/zh/oss/developer-reference/list-of-operations-by-function).
A few SDK-only groups (CloudBox, the two action wrappers, overwrite/metadata
configuration) use descriptive labels because the official index does not expose
a one-to-one family name.

| Official family | n | Go v1.6.2 wrappers (`T` typed+wire-tested; unmarked = gap) |
|---|---:|---|
| Service and region | 2 | `ListBuckets` T, `DescribeRegions` T |
| Bucket basics and discovery | 5 | `PutBucket` T, `DeleteBucket` T, `GetBucketInfo` T, `GetBucketLocation` T, `GetBucketStat` T |
| Bucket listings (data reads) | 2 | `ListObjects` T, `ListObjectsV2` T |
| Bucket ACL | 2 | `PutBucketAcl` T, `GetBucketAcl` T |
| Bucket versioning | 3 | `PutBucketVersioning` T, `GetBucketVersioning` T, `ListObjectVersions` T |
| Request payment | 2 | `PutBucketRequestPayment`, `GetBucketRequestPayment` |
| Access monitoring | 2 | `PutBucketAccessMonitor`, `GetBucketAccessMonitor` |
| Archive direct read | 2 | `GetBucketArchiveDirectRead`, `PutBucketArchiveDirectRead` |
| CNAME and CNAME token | 5 | `PutCname`, `ListCname`, `DeleteCname`, `GetCnameToken`, `CreateCnameToken` |
| CORS and preflight | 4 | `PutBucketCors` T, `GetBucketCors` T, `DeleteBucketCors` T, `OptionObject` |
| Bucket encryption | 3 | `PutBucketEncryption` T, `GetBucketEncryption` T, `DeleteBucketEncryption` T |
| HTTPS/TLS configuration | 2 | `GetBucketHttpsConfig`, `PutBucketHttpsConfig` |
| Inventory | 4 | `PutBucketInventory`, `GetBucketInventory`, `ListBucketInventory`, `DeleteBucketInventory` |
| Lifecycle | 3 | `PutBucketLifecycle` T, `GetBucketLifecycle` T, `DeleteBucketLifecycle` T |
| Logging and custom log fields | 6 | `PutBucketLogging` T, `GetBucketLogging` T, `DeleteBucketLogging` T, `PutUserDefinedLogFieldsConfig`, `GetUserDefinedLogFieldsConfig`, `DeleteUserDefinedLogFieldsConfig` |
| Metadata table configuration | 5 | `CreateBucketMetadataConfiguration`, `GetBucketMetadataConfiguration`, `DeleteBucketMetadataConfiguration`, `UpdateBucketMetadataInventoryTableConfiguration`, `UpdateBucketMetadataJournalTableConfiguration` |
| Data indexing / MetaQuery | 4 | `GetMetaQueryStatus`, `CloseMetaQuery`, `DoMetaQuery`, `OpenMetaQuery` |
| Object FC access point | 10 | `CreateAccessPointForObjectProcess`, `GetAccessPointForObjectProcess`, `ListAccessPointsForObjectProcess`, `DeleteAccessPointForObjectProcess`, `GetAccessPointConfigForObjectProcess`, `PutAccessPointConfigForObjectProcess`, `PutAccessPointPolicyForObjectProcess`, `GetAccessPointPolicyForObjectProcess`, `DeleteAccessPointPolicyForObjectProcess`, `WriteGetObjectResponse` |
| Bucket object-WORM configuration | 2 | `PutBucketObjectWormConfiguration`, `GetBucketObjectWormConfiguration` |
| Bucket overwrite protection | 3 | `PutBucketOverwriteConfig`, `GetBucketOverwriteConfig`, `DeleteBucketOverwriteConfig` |
| Bucket policy | 4 | `PutBucketPolicy` T, `GetBucketPolicy` T, `DeleteBucketPolicy` T, `GetBucketPolicyStatus` |
| Bucket public access block | 3 | `GetBucketPublicAccessBlock` T, `PutBucketPublicAccessBlock` T, `DeleteBucketPublicAccessBlock` T |
| Bucket storage quota | 3 | `PutBucketStorageQuota`, `GetBucketStorageQuota`, `DeleteBucketStorageQuota` |
| Redundancy transition | 5 | `ListBucketDataRedundancyTransition`, `GetBucketDataRedundancyTransition`, `CreateBucketDataRedundancyTransition`, `DeleteBucketDataRedundancyTransition`, `ListUserDataRedundancyTransition` |
| Referer / hotlink protection | 2 | `PutBucketReferer`, `GetBucketReferer` |
| Replication and RTC | 6 | `PutBucketRtc`, `PutBucketReplication`, `GetBucketReplication`, `GetBucketReplicationLocation`, `GetBucketReplicationProgress`, `DeleteBucketReplication` |
| Resource group | 2 | `GetBucketResourceGroup`, `PutBucketResourceGroup` |
| Image style | 4 | `PutStyle`, `ListStyle`, `GetStyle`, `DeleteStyle` |
| Bucket tags | 3 | `PutBucketTags` T, `GetBucketTags` T, `DeleteBucketTags` T |
| Transfer acceleration | 2 | `PutBucketTransferAcceleration`, `GetBucketTransferAcceleration` |
| Website | 3 | `GetBucketWebsite`, `PutBucketWebsite`, `DeleteBucketWebsite` |
| Bucket WORM | 5 | `InitiateBucketWorm`, `AbortBucketWorm`, `CompleteBucketWorm`, `ExtendBucketWorm`, `GetBucketWorm` |
| Access points | 7 | `ListAccessPoints`, `GetAccessPoint`, `GetAccessPointPolicy`, `DeleteAccessPointPolicy`, `PutAccessPointPolicy`, `DeleteAccessPoint`, `CreateAccessPoint` |
| Access-point public access block | 3 | `GetAccessPointPublicAccessBlock`, `PutAccessPointPublicAccessBlock`, `DeleteAccessPointPublicAccessBlock` |
| Account public access block | 3 | `GetPublicAccessBlock`, `PutPublicAccessBlock`, `DeletePublicAccessBlock` |
| CloudBox discovery | 1 | `ListCloudBoxes` |
| Data pipeline action wrapper | 1 | `DoDataPipeLineAction` |
| MetaQuery action wrapper | 1 | `DoMetaQueryAction` |
| Object basic read/write/delete/restore | 11 | `PutObject` T, `GetObject` T, `CopyObject` T, `AppendObject`, `SealAppendObject`, `DeleteObject` T, `DeleteMultipleObjects` T, `HeadObject` T, `GetObjectMeta` T, `RestoreObject` T, `CleanRestoredObject` T |
| Object ACL | 2 | `PutObjectAcl` T, `GetObjectAcl` T |
| Multipart upload | 7 | `InitiateMultipartUpload` T, `UploadPart` T, `UploadPartCopy` T, `CompleteMultipartUpload` T, `AbortMultipartUpload` T, `ListMultipartUploads` T, `ListParts` T |
| Symlink | 2 | `PutSymlink` T, `GetSymlink` T |
| Object tags | 3 | `PutObjectTagging` T, `GetObjectTagging` T, `DeleteObjectTagging` T |
| Object processing | 2 | `ProcessObject`, `AsyncProcessObject` |
| Object WORM (retention/legal hold) | 4 | `PutObjectRetention`, `GetObjectRetention`, `PutObjectLegalHold`, `GetObjectLegalHold` |
| Select object | 2 | `CreateSelectObjectMeta`, `SelectObject` |
| **Total** | **162** | **58 T typed+wire-tested; 104 gaps** |

The near-term targets in §6 remain unmarked gaps in this inventory; "target" is
a priority note, not a typed/wire status.

## 3. Adjacent public packages: 96 wrappers

These are explicitly counted in the 258 denominator but kept out of the core
162. None is typed in this crate. Official entries:
[OSS Vectors](https://help.aliyun.com/zh/oss/developer-reference/apis-for-operations-on-vector-buckets/),
[OSS Tables](https://help.aliyun.com/zh/oss/developer-reference/tablebucket-api/),
[Agentic Bucket](https://help.aliyun.com/zh/oss/developer-reference/apis-for-oss-agentic-bucket/),
[AI VibeFlow / data processing](https://help.aliyun.com/zh/oss/developer-reference/ai-vibeflow-operation/).

| Package / official family | n | Go v1.6.2 wrappers (all gaps here) |
|---|---:|---|
| `dataprocess`: data pipeline / AI VibeFlow | 6 | `PutDataPipelineConfiguration`, `GetDataPipelineConfiguration`, `DeleteDataPipelineConfiguration`, `ListDataPipelineConfigurations`, `PauseDataPipeline`, `RestartDataPipeline` |
| `dataprocess`: Dataset | 5 | `CreateDataset`, `GetDataset`, `UpdateDataset`, `DeleteDataset`, `ListDatasets` |
| `dataprocess`: file metadata | 1 | `DeleteFileMeta` |
| `dataprocess`: MetaQuery and query | 6 | `SimpleQuery`, `SemanticQuery`, `OpenMetaQuery`, `GetMetaQueryStatus`, `DoMetaQuery`, `CloseMetaQuery` |
| `dataprocess`: SmartCluster | 5 | `CreateSmartCluster`, `GetSmartCluster`, `UpdateSmartCluster`, `DeleteSmartCluster`, `ListSmartClusters` |
| **`dataprocess` subtotal** | **23** | |
| `tables`: TableBucket | 4 | `CreateTableBucket`, `GetTableBucket`, `ListTableBuckets`, `DeleteTableBucket` |
| `tables`: TableBucket encryption | 3 | `PutTableBucketEncryption`, `GetTableBucketEncryption`, `DeleteTableBucketEncryption` |
| `tables`: TableBucket maintenance | 2 | `GetTableBucketMaintenanceConfiguration`, `PutTableBucketMaintenanceConfiguration` |
| `tables`: TableBucket policy | 3 | `PutTableBucketPolicy`, `GetTableBucketPolicy`, `DeleteTableBucketPolicy` |
| `tables`: Namespace | 4 | `CreateNamespace`, `GetNamespace`, `ListNamespaces`, `DeleteNamespace` |
| `tables`: Table | 5 | `CreateTable`, `GetTable`, `ListTables`, `DeleteTable`, `RenameTable` |
| `tables`: Table encryption | 1 | `GetTableEncryption` |
| `tables`: Table maintenance | 2 | `GetTableMaintenanceConfiguration`, `PutTableMaintenanceConfiguration` |
| `tables`: maintenance job status | 1 | `GetTableMaintenanceJobStatus` |
| `tables`: metadata location | 2 | `GetTableMetadataLocation`, `UpdateTableMetadataLocation` |
| `tables`: Table policy | 3 | `PutTablePolicy`, `GetTablePolicy`, `DeleteTablePolicy` |
| **`tables` subtotal** | **30** | |
| `vectors`: vector bucket | 4 | `PutVectorBucket`, `GetVectorBucket`, `ListVectorBuckets`, `DeleteVectorBucket` |
| `vectors`: bucket policy | 3 | `PutBucketPolicy`, `GetBucketPolicy`, `DeleteBucketPolicy` |
| `vectors`: bucket logging | 3 | `PutBucketLogging`, `GetBucketLogging`, `DeleteBucketLogging` |
| `vectors`: vector index | 5 | `PutVectorIndex`, `GetVectorIndex`, `ListVectorIndexes`, `DeleteVectorIndex`, `PutVectorIndexFusion` |
| `vectors`: vector data | 6 | `PutVectors`, `GetVectors`, `ListVectors`, `DeleteVectors`, `QueryVectors`, `QueryVectorsFusion` |
| **`vectors` subtotal** | **21** | |
| `agentic`: lifecycle and bucket spaces | 6 | `CreateAgenticBucket`, `DeleteAgenticBucket`, `GetAgenticBucket`, `ListAgenticBuckets`, `PutAgenticBucketStatus`, `ListBucketSpaces` |
| `agentic`: ACL | 2 | `PutAgenticBucketAcl`, `GetAgenticBucketAcl` |
| `agentic`: encryption | 3 | `PutAgenticBucketEncryption`, `GetAgenticBucketEncryption`, `DeleteAgenticBucketEncryption` |
| `agentic`: policy | 3 | `PutAgenticBucketPolicy`, `GetAgenticBucketPolicy`, `DeleteAgenticBucketPolicy` |
| `agentic`: public access block | 3 | `PutAgenticBucketPublicAccessBlock`, `GetAgenticBucketPublicAccessBlock`, `DeleteAgenticBucketPublicAccessBlock` |
| `agentic`: storage quota | 3 | `PutAgenticBucketStorageQuota`, `GetAgenticBucketStorageQuota`, `DeleteAgenticBucketStorageQuota` |
| `agentic`: versioning | 2 | `PutAgenticBucketVersioning`, `GetAgenticBucketVersioning` |
| **`agentic` subtotal** | **22** | |
| **Adjacent total** | **96** | |

The `vectors` `PutBucketPolicy`/`GetBucketPolicy`/`DeleteBucketPolicy` and
`PutBucketLogging`/`GetBucketLogging`/`DeleteBucketLogging` names collide with
core bucket names but are distinct `VectorsClient` methods. They are not double
counted against the core 162.

## 4. S3 surface boundary

The root `oss-native-sdk` has no `aws-sdk-s3` dependency and no S3 reexport, so
this document reports no AWS SDK S3 API count for the root crate. A separate,
independently buildable `s3-compat/` crate (`oss-s3-compat`) pins
`aws-sdk-s3 = 1.163.0` and exposes only an explicit configuration, endpoint, and
checksum/retry policy around the upstream client. It is not counted in this
crate's 58 typed operations and makes no OSS compatibility claim beyond its
documented subset. Its hermetic tests wire-assert only the exact subset named in
`s3-compat/README.md`: Alibaba public/internal endpoints, bucket-as-subdomain
addressing and the pre-signing guard, SigV4 scope, exact-body SHA-256, and the
required-CRC32/no-`Content-MD5` `DeleteObjects` caveat. There is no live OSS
request or cloud validation. If an
application reexports an AWS S3 SDK, that reexport is the AWS SDK's generated
surface, not evidence that Alibaba OSS implements it.

| S3-related surface | Count | Evidence | Status |
|---|---:|---|---|
| Documented Alibaba S3 subset, ordinary buckets | 27 | [official compatibility table](https://help.aliyun.com/zh/oss/developer-reference/compatibility-with-amazon-s3) | documented, not implemented/verified in the root crate |
| S3 browser form POST | 1 of 27 (`PostObject`) | same table; form-policy signing, not header signing | separate surface; not implemented |
| Documented S3 Vectors subset | 16, plus 5 documented-unsupported | same page, S3 Vectors section | separate endpoint/JSON surface; not implemented |
| S3 Control | — | no OSS S3 Control entry found on the reviewed compatibility pages | not counted |
| S3 Tables | — | [separate Iceberg REST Catalog / S3 Tables compatibility](https://help.aliyun.com/zh/oss/user-guide/iceberg-rest-api-compatibility) | documented separately; not counted in the 27 |
| Root-crate AWS SDK S3 dependency/reexport | 0 | `Cargo.toml` has no `aws-sdk-s3` and no reexport | not counted |
| Separate `s3-compat/` facade | `aws-sdk-s3 = 1.163.0` | `s3-compat/Cargo.toml`, `s3-compat/README.md` | independently buildable; not part of this crate's dependency graph |
| S3 wire-tested subset in `s3-compat` | 5 request shapes + presign/guard checks | `s3-compat/tests/wire.rs` | `PutObject`, `UploadPart`, `CompleteMultipartUpload`, `DeleteObjects` (required CRC32, no `Content-MD5`), `HeadObject` request-only; presigning and pre-signing bucket/host guard; no cloud validation or live claim |
| Verified S3 wire in the root crate | 0 | root loopback tests are native OSS | none |

The 27 documented ordinary-bucket operations are:

| S3 group | n | Operations |
|---|---:|---|
| Bucket | 12 | `PutBucket`, `DeleteBucket`, `GetBucket`, `GetBucketV2`, `GetBucketACL`, `GetBucketLifecycle`, `GetBucketLocation`, `GetBucketLogging`, `HeadBucket`, `PutBucketACL`, `PutBucketLifecycle`, `PutBucketLogging` |
| Object | 9 | `DeleteObject`, `DeleteObjects`, `GetObject`, `GetObjectACL`, `HeadObject`, `PostObject`, `PutObject`, `PutObjectCopy`, `PutObjectACL` |
| Multipart | 6 | `InitiateMultipartUpload`, `AbortMultipartUpload`, `CompleteMultipartUpload`, `ListParts`, `UploadPart`, `UploadPartCopy` |

This is a compatibility subset, not a one-to-one rename: for example S3
`GetBucket`/`GetBucketV2` correspond to native `ListObjects`/`ListObjectsV2`,
S3 `DeleteObjects` to native `DeleteMultipleObjects`, and S3 `PutObjectCopy` to
native `CopyObject`. `PostObject` is an HTML-form/browser POST with a separate
policy-signature flow; it is not the native V4 header path and is not evidence
that the other object operations work over S3. The documented subset is
virtual-hosted only; path-style requests are not supported. ACL and storage-class
mappings also differ and are field-level, not counted here.

The 16 documented S3 Vectors operations are `CreateVectorBucket`,
`DeleteVectorBucket`, `GetVectorBucket`, `ListVectorBuckets`, `CreateIndex`,
`DeleteIndex`, `GetIndex`, `ListIndexes`, `PutVectors`, `GetVectors`,
`DeleteVectors`, `ListVectors`, `QueryVectors`, `PutVectorBucketPolicy`,
`GetVectorBucketPolicy`, and `DeleteVectorBucketPolicy`. The page separately
lists `UpdateIndexMode`, `PutVectorBucketDefaultIndexMode`, `TagResource`,
`UntagResource`, and `ListTagsForResource` as unsupported (405). The 21 native
`oss/vectors` wrappers in §3 are a different surface; Fusion-mode index/query
and vector-bucket logging are native-only in the reviewed compatibility page.

OSS Tables separately documents Apache Iceberg REST Catalog and AWS S3 Tables
compatibility on a TableBucket/Iceberg surface. That is not the 27-operation
ordinary-bucket S3 subset and is not a count in this document. No OSS S3 Control
compatibility entry was found on the reviewed pages; the native AccessPoint and
Object FC AccessPoint wrappers in §2 are OSS operations, not S3 Control. OSS-HDFS
is a separate access service and is not counted.

## 5. Tooling gaps outside the operation denominator

These are useful parity features but not REST operation wrappers:

| Area | Examples | Why excluded |
|---|---|---|
| Options/config | `WithEndpoint`, `WithRegion`, `WithRetryer`, `WithSignatureVersion`, `WithUsePathStyle` | client configuration, not an operation |
| Constructors | `NewClient`, `NewConfig`, `LoadDefaultConfig` | object construction |
| Paginators | `NewListBucketsPaginator`, `NewListObjectsV2Paginator`, `NewListPartsPaginator` | aggregation over existing operations |
| Presign | `Presign`, `PresignExpiration`, `PresignExpires` | URL-signing helper; POST-object form signing is a different surface |
| Transfer helpers | `NewUploader`, `NewDownloader`, `NewCopier`, `Uploader.Upload*`, `Downloader.Download*` | orchestration, not one REST operation |
| File-like helpers | `AppendFile`, `OpenFile`, `OpenWriteOnlyFile`, `PutObjectFromFile`, `GetObjectToFile*` | convenience wrappers over `*Object` operations |
| Existence helpers | `IsBucketExist`, `IsObjectExist` | HEAD-based convenience checks |
| Generic transport | `InvokeOperation`, `MarshalInput`, `UnmarshalOutput`, `ToClientError` | low-level escape hatches |
| Signature/credential/retry/transport | `oss/signer`, `oss/credentials`, `oss/retry`, `oss/transport`, `oss/crypto` | supporting machinery |

## 6. Practical next targets

Targets are not typed and are not included in the 58. The list follows the
remaining object-lifecycle and bounded control-plane gaps:

| Target | Why next | Go reference |
|---|---|---|
| `AppendObject`, `SealAppendObject` | append-only object path | `Client.AppendObject`, `Client.SealAppendObject` |
| `SelectObject`, `CreateSelectObjectMeta` | query-in-place path | `Client.SelectObject`, `Client.CreateSelectObjectMeta` |
| `OptionObject` | CORS preflight check; the three CORS configuration wrappers are covered | `Client.OptionObject` |
| `GetBucketPolicyStatus` | policy status read; Put/Get/Delete policy are covered | `Client.GetBucketPolicyStatus` |
| `versionId` on Delete/ObjectTagging/Symlink | complete version-addressed workflows; reads are covered and `UploadPartCopy` can select a source version | `Client.DeleteObject`, `Client.*ObjectTagging`, `Client.*Symlink` |
| Bucket website/referer/replication/inventory/WORM/access points/resource groups | remaining bucket families | `Client.PutBucketWebsite`, etc. |

Tables, Vectors, DataProcessing, Agentic Bucket, OSS Tables S3 compatibility, and
S3 Control remain outside this native core. They are not "next" by default.

## 7. Known boundary issues

1. **Baseline is release-branched, not published.** The 58 typed operations are
   committed on `release/sdk-0.2.0` (native crate version `0.2.0`,
   `publish = false`). All wire suites were re-run before the commit, but this
   repository has no registry release, git tag, or remote merge yet.
2. **Wrapper count is not GA count.** The Go SDK is the denominator because it
   is a mature public client, but a wrapper can be preview, region-limited, or
   undocumented on the public REST pages. Counts describe the client surface,
   not service availability.
3. **Names collide across clients.** Core, `vectors`, and `dataprocess` reuse
   names such as `PutBucketPolicy` and the MetaQuery operations. Counts are per
   `Client` method, not global unique operation names.
4. **Action wrappers compress multiple actions.** `DoDataPipeLineAction` and
   `DoMetaQueryAction` each count once even if the action query carries several
   operations.
5. **S3 evidence is separate.** The 27 ordinary S3 operations and 16 S3 Vectors
   operations are documented compatibility subsets only. `PostObject` is a
   separate browser-form surface. The independently buildable `s3-compat/` crate
   uses `aws-sdk-s3 = 1.163.0` and wire-tests only its named subset; no cloud
   validation is claimed. The root crate has no S3 dependency or reexport. S3
   Tables is documented separately on an Iceberg REST Catalog surface; no S3
   Control subset was found on the reviewed pages.
6. **Operation-level only.** This document does not compare request fields,
   response fields, error codes, headers, pagination semantics, or signing
   behavior. A typed Rust operation is not field-complete. The bucket policy is
   deliberately an opaque validated JSON document, and `GetBucketInfo`/
   `GetBucketStat` expose typed subsets; lifecycle fails closed on unmodeled
   response elements (including legacy `Date`) rather than dropping them,
   because PUT replaces the whole configuration.
7. **Official pages move.** Links were checked on 2026-12-05; the pinned Go tag
   is stable, but Alibaba Help Center content can change.

## 8. Sources

| Source | Pinned URL |
|---|---|
| Go SDK v1.6.2 tag | https://github.com/aliyun/alibabacloud-oss-go-sdk-v2/tree/v1.6.2 |
| Go SDK v1.6.2 commit | https://github.com/aliyun/alibabacloud-oss-go-sdk-v2/tree/451e264d7699a0b986b79ded91b34d22d4238e6a |
| Go SDK package docs | https://pkg.go.dev/github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss@v1.6.2 |
| Go core wrapper directory | https://github.com/aliyun/alibabacloud-oss-go-sdk-v2/tree/v1.6.2/oss |
| Go core bucket wrappers | https://github.com/aliyun/alibabacloud-oss-go-sdk-v2/blob/v1.6.2/oss/api_op_bucket.go |
| Go core object wrappers | https://github.com/aliyun/alibabacloud-oss-go-sdk-v2/blob/v1.6.2/oss/api_op_object.go |
| Go Tables wrappers | https://github.com/aliyun/alibabacloud-oss-go-sdk-v2/tree/v1.6.2/oss/tables |
| Go Vectors wrappers | https://github.com/aliyun/alibabacloud-oss-go-sdk-v2/tree/v1.6.2/oss/vectors |
| Go DataProcess wrappers | https://github.com/aliyun/alibabacloud-oss-go-sdk-v2/tree/v1.6.2/oss/dataprocess |
| Go Agentic wrappers | https://github.com/aliyun/alibabacloud-oss-go-sdk-v2/tree/v1.6.2/oss/agentic |
| Official API overview | https://help.aliyun.com/zh/oss/developer-reference/list-of-operations-by-function |
| Official API reference index | https://help.aliyun.com/zh/oss/developer-reference/api-reference/ |
| Official service operations | https://help.aliyun.com/zh/oss/developer-reference/service-operations/ |
| Official region operations | https://help.aliyun.com/zh/oss/developer-reference/region-operations/ |
| Official bucket operations | https://help.aliyun.com/zh/oss/developer-reference/bucket-operations/ |
| Official object operations | https://help.aliyun.com/zh/oss/developer-reference/object-operations/ |
| Official multipart upload | https://help.aliyun.com/zh/oss/developer-reference/multipart-upload-2/ |
| Official versioning | https://help.aliyun.com/zh/oss/developer-reference/versioning-1/ |
| Official S3 compatibility | https://help.aliyun.com/zh/oss/developer-reference/compatibility-with-amazon-s3 |
| Official OSS Tables S3 Tables/Iceberg compatibility | https://help.aliyun.com/zh/oss/user-guide/iceberg-rest-api-compatibility |
| Official S3/OSS V4 form signing | https://help.aliyun.com/zh/oss/developer-reference/signature-version-4-recommend |
| Official OSS Vectors operations | https://help.aliyun.com/zh/oss/developer-reference/apis-for-operations-on-vector-buckets/ |
| Official OSS Tables API | https://help.aliyun.com/zh/oss/developer-reference/tablebucket-api/ |
| Official Agentic Bucket API | https://help.aliyun.com/zh/oss/developer-reference/apis-for-oss-agentic-bucket/ |
| Official AI VibeFlow operations | https://help.aliyun.com/zh/oss/developer-reference/ai-vibeflow-operation/ |

Counts were recalculated from the tag archive; key links returned HTTP 200 on
2026-12-05. No real credentials or OSS requests were used.